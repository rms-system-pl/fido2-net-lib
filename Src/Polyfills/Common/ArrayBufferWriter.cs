// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
// System.Buffers.ArrayBufferWriter<T> is public on .NET Core 3.0+; downlevel only System.Text.Json carries an internal
// copy, which this accessible internal type takes precedence over. Adapted from dotnet/runtime (MIT License,
// .NET Foundation) with a simplified growth policy.
#if !NET
#nullable enable
using System;

namespace System.Buffers;

internal sealed class ArrayBufferWriter<T> : IBufferWriter<T>
{
    private const int DefaultInitialBufferSize = 256;

    private T[] _buffer;
    private int _index;

    public ArrayBufferWriter()
    {
        _buffer = [];
        _index = 0;
    }

    public ArrayBufferWriter(int initialCapacity)
    {
        if (initialCapacity <= 0)
            throw new ArgumentException(null, nameof(initialCapacity));

        _buffer = new T[initialCapacity];
        _index = 0;
    }

    public ReadOnlyMemory<T> WrittenMemory => _buffer.AsMemory(0, _index);

    public ReadOnlySpan<T> WrittenSpan => _buffer.AsSpan(0, _index);

    public int WrittenCount => _index;

    public int Capacity => _buffer.Length;

    public int FreeCapacity => _buffer.Length - _index;

    public void Clear()
    {
        _buffer.AsSpan(0, _index).Clear();
        _index = 0;
    }

    public void Advance(int count)
    {
        if (count < 0)
            throw new ArgumentException(null, nameof(count));

        if (_index > _buffer.Length - count)
            throw new InvalidOperationException("Cannot advance past the end of the buffer.");

        _index += count;
    }

    public Memory<T> GetMemory(int sizeHint = 0)
    {
        CheckAndResizeBuffer(sizeHint);
        return _buffer.AsMemory(_index);
    }

    public Span<T> GetSpan(int sizeHint = 0)
    {
        CheckAndResizeBuffer(sizeHint);
        return _buffer.AsSpan(_index);
    }

    private void CheckAndResizeBuffer(int sizeHint)
    {
        if (sizeHint < 0)
            throw new ArgumentException(null, nameof(sizeHint));

        if (sizeHint == 0)
            sizeHint = 1;

        if (sizeHint > FreeCapacity)
        {
            int currentLength = _buffer.Length;
            int growBy = Math.Max(sizeHint, currentLength);

            if (currentLength == 0)
                growBy = Math.Max(growBy, DefaultInitialBufferSize);

            Array.Resize(ref _buffer, checked(currentLength + growBy));
        }
    }
}
#endif
