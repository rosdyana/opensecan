using System.Buffers;
using System.Text;
using System.Text.Json;

namespace PrScan.Dependencies;

/// <summary>Counts bytes actually read and fails past the cap, whatever a header claims.</summary>
internal sealed class LimitedStream(Stream inner, long max, string what, CancellationToken ct = default) : Stream
{
    private long _read;
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => _read; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));
    public override int Read(Span<byte> buffer) => Count(inner.Read(buffer));
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        Count(await inner.ReadAsync(buffer, cancellationToken));
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    private int Count(int n)
    {
        ct.ThrowIfCancellationRequested();
        _read += n;
        if (_read > max) throw new ParseLimitException($"{what} is larger than {max / (1024 * 1024)} MB");
        return n;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) inner.Dispose();
        base.Dispose(disposing);
    }
}

/// <summary>Lines from a stream with a length cap per line, so a file without newlines cannot exhaust memory.</summary>
internal sealed class BoundedLines(Stream stream, int maxLineChars) : IDisposable
{
    private readonly StreamReader _reader = new(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true, bufferSize: 64 * 1024);
    private readonly char[] _buf = new char[64 * 1024];
    private int _pos, _len;
    private bool _eof;
    private bool _pendingLf;
    public int LineNumber { get; private set; }

    public string? ReadLine()
    {
        var sb = (StringBuilder?)null;
        while (true)
        {
            if (_pos >= _len)
            {
                if (_eof) break;
                _len = _reader.Read(_buf, 0, _buf.Length);
                _pos = 0;
                if (_len == 0) { _eof = true; break; }
            }
            if (_pendingLf)
            {
                _pendingLf = false;
                if (_buf[_pos] == '\n') { _pos++; continue; }
            }
            var span = _buf.AsSpan(_pos, _len - _pos);
            var i = span.IndexOfAny('\n', '\r');
            if (i >= 0)
            {
                var piece = span[..i];
                sb ??= new StringBuilder();
                if (sb.Length + piece.Length > maxLineChars) throw new ParseLimitException("a line is longer than the allowed maximum");
                sb.Append(piece);
                var cr = span[i] == '\r';
                _pos += i + 1;
                if (cr) { if (_pos < _len) { if (_buf[_pos] == '\n') _pos++; } else _pendingLf = true; }
                LineNumber++;
                return sb.ToString();
            }
            sb ??= new StringBuilder();
            if (sb.Length + span.Length > maxLineChars) throw new ParseLimitException("a line is longer than the allowed maximum");
            sb.Append(span);
            _pos = _len;
        }
        if (sb is { Length: > 0 }) { LineNumber++; return sb.ToString(); }
        return null;
    }

    public void Dispose() => _reader.Dispose();
}

/// <summary>
/// Pull parser over a JSON stream with a bounded buffer. Never materializes the document. Depth is capped and a single
/// token larger than the limit raises <see cref="ParseLimitException"/>; malformed or truncated JSON raises <see cref="JsonException"/>.
/// </summary>
internal sealed class JsonPull : IDisposable
{
    private readonly Stream _stream;
    private readonly int _maxToken;
    private readonly int _maxDepth;
    private byte[] _buf;
    private int _start, _end;
    private bool _eof, _first = true;
    private JsonReaderState _state;
    private int _linesBefore;

    public JsonPull(Stream stream, ParseLimits limits)
    {
        _stream = stream;
        _maxToken = limits.MaxTokenBytes;
        _maxDepth = limits.MaxDepth;
        _buf = ArrayPool<byte>.Shared.Rent(64 * 1024);
        _state = new JsonReaderState(new JsonReaderOptions { MaxDepth = limits.MaxDepth, CommentHandling = JsonCommentHandling.Skip });
    }

    public JsonTokenType Type { get; private set; }
    public string? Text { get; private set; }
    public int Line { get; private set; }
    public int Depth { get; private set; }

    public bool Read()
    {
        while (true)
        {
            if (_first && _end - _start >= 3)
            {
                if (_buf[_start] == 0xEF && _buf[_start + 1] == 0xBB && _buf[_start + 2] == 0xBF) _start += 3;
                _first = false;
            }
            var span = new ReadOnlySpan<byte>(_buf, _start, _end - _start);
            var reader = new Utf8JsonReader(span, _eof, _state);
            bool ok;
            try { ok = reader.Read(); }
            catch (JsonException) { throw; }
            var consumed = (int)reader.BytesConsumed;
            if (ok)
            {
                Type = reader.TokenType;
                Depth = reader.CurrentDepth;
                Text = reader.TokenType switch
                {
                    JsonTokenType.PropertyName or JsonTokenType.String => reader.GetString(),
                    JsonTokenType.Number => Encoding.UTF8.GetString(reader.ValueSpan),
                    JsonTokenType.True => "true",
                    JsonTokenType.False => "false",
                    _ => null,
                };
                var before = span[..(int)reader.TokenStartIndex];
                Line = _linesBefore + Count(before) + 1;
                _linesBefore += Count(span[..consumed]);
                _start += consumed;
                _state = reader.CurrentState;
                return true;
            }
            _linesBefore += Count(span[..consumed]);
            _start += consumed;
            _state = reader.CurrentState;
            if (_eof) return false;
            Fill();
        }
    }

    private static int Count(ReadOnlySpan<byte> s)
    {
        var n = 0;
        foreach (var b in s) if (b == (byte)'\n') n++;
        return n;
    }

    private void Fill()
    {
        if (_start > 0)
        {
            Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start);
            _end -= _start;
            _start = 0;
        }
        if (_end == _buf.Length)
        {
            if (_buf.Length >= _maxToken + 64 * 1024) throw new ParseLimitException("a JSON value is larger than the allowed maximum");
            var bigger = ArrayPool<byte>.Shared.Rent(Math.Min(_buf.Length * 2, _maxToken + 64 * 1024));
            Buffer.BlockCopy(_buf, 0, bigger, 0, _end);
            ArrayPool<byte>.Shared.Return(_buf);
            _buf = bigger;
        }
        var n = _stream.Read(_buf, _end, _buf.Length - _end);
        if (n == 0) _eof = true;
        else _end += n;
    }

    /// <summary>Skips the value starting at the current token (after reading a property name, call Read() then this).</summary>
    public void SkipValue()
    {
        if (Type is JsonTokenType.StartObject or JsonTokenType.StartArray)
        {
            var d = Depth;
            while (Read())
                if (Depth == d && Type is JsonTokenType.EndObject or JsonTokenType.EndArray) return;
            throw new JsonException("unexpected end of JSON");
        }
    }

    public int MaxDepth => _maxDepth;

    public void Dispose()
    {
        ArrayPool<byte>.Shared.Return(_buf);
        _buf = [];
    }
}
