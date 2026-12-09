// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
// Static members of System types that are missing downlevel, supplied as C# 14 extension members so that the call
// sites stay identical to the net8.0/net10.0 code. Real members always win over extension members, and the exception
// types keep their identity for 'throw new', 'catch' and constraints.
#if !NET
#nullable enable
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace System;

internal static class SystemPolyfills
{
    extension(ArgumentNullException)
    {
        public static void ThrowIfNull([NotNull] object? argument, [CallerArgumentExpression(nameof(argument))] string? paramName = null)
        {
            if (argument is null)
                throw new ArgumentNullException(paramName);
        }
    }

    extension(ArgumentException)
    {
        public static void ThrowIfNullOrWhiteSpace([NotNull] string? argument, [CallerArgumentExpression(nameof(argument))] string? paramName = null)
        {
            if (argument is null)
                throw new ArgumentNullException(paramName);

            if (string.IsNullOrWhiteSpace(argument))
                throw new ArgumentException("The value cannot be an empty string or composed entirely of whitespace.", paramName);
        }
    }

    extension(Convert)
    {
        /// <summary>Upper-case hexadecimal, as on .NET 5+.</summary>
        public static string ToHexString(byte[] inArray)
        {
            if (inArray is null)
                throw new ArgumentNullException(nameof(inArray));

            return Hex.Encode(inArray);
        }

        public static string ToHexString(ReadOnlySpan<byte> bytes) => Hex.Encode(bytes);

        /// <summary>Strict: only [0-9A-Fa-f] and an even length, with the .NET 5+ exception types.</summary>
        public static byte[] FromHexString(string s)
        {
            if (s is null)
                throw new ArgumentNullException(nameof(s));

            return Hex.Decode(s.AsSpan());
        }

        public static byte[] FromHexString(ReadOnlySpan<char> chars) => Hex.Decode(chars);
    }

    extension(Enum)
    {
        public static bool IsDefined<TEnum>(TEnum value) where TEnum : struct, Enum => Enum.IsDefined(typeof(TEnum), value);
    }

    extension(DateTimeOffset)
    {
        /// <summary>1970-01-01T00:00:00Z.</summary>
        public static DateTimeOffset UnixEpoch => new(621355968000000000L, TimeSpan.Zero);
    }

    extension(Random)
    {
        /// <summary>A thread-safe shared instance; System.Random itself is not thread-safe. Never used for secrets.</summary>
        public static Random Shared => LockedRandom.Instance;
    }

    extension(OperatingSystem)
    {
        public static bool IsMacOS() => RuntimeInformation.IsOSPlatform(OSPlatform.OSX);
    }

    extension(string)
    {
        public static string Concat(ReadOnlySpan<char> str0, ReadOnlySpan<char> str1)
        {
            char[] chars = new char[str0.Length + str1.Length];
            str0.CopyTo(chars);
            str1.CopyTo(chars.AsSpan(str0.Length));
            return new string(chars);
        }
    }

    private static class Hex
    {
        public static string Encode(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length == 0)
                return string.Empty;

            char[] chars = new char[bytes.Length * 2];

            for (int i = 0; i < bytes.Length; i++)
            {
                chars[2 * i] = ToChar(bytes[i] >> 4);
                chars[(2 * i) + 1] = ToChar(bytes[i] & 0xF);
            }

            return new string(chars);
        }

        public static byte[] Decode(ReadOnlySpan<char> chars)
        {
            if (chars.Length == 0)
                return [];

            if (chars.Length % 2 != 0)
                throw new FormatException("The input is not a valid hex string as its length is not a multiple of 2.");

            byte[] result = new byte[chars.Length / 2];

            for (int i = 0; i < result.Length; i++)
            {
                int high = FromChar(chars[2 * i]);
                int low = FromChar(chars[(2 * i) + 1]);

                if ((high | low) < 0)
                    throw new FormatException("The input is not a valid hex string as it contains a non-hex character.");

                result[i] = (byte)((high << 4) | low);
            }

            return result;
        }

        private static char ToChar(int nibble) => (char)(nibble < 10 ? '0' + nibble : 'A' + nibble - 10);

        private static int FromChar(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'A' and <= 'F' => c - 'A' + 10,
            >= 'a' and <= 'f' => c - 'a' + 10,
            _ => -1,
        };
    }

    private sealed class LockedRandom : Random
    {
        public static readonly LockedRandom Instance = new();

        private readonly object _gate = new();

        public override int Next()
        {
            lock (_gate)
                return base.Next();
        }

        public override int Next(int maxValue)
        {
            lock (_gate)
                return base.Next(maxValue);
        }

        public override int Next(int minValue, int maxValue)
        {
            lock (_gate)
                return base.Next(minValue, maxValue);
        }

        public override double NextDouble()
        {
            lock (_gate)
                return base.NextDouble();
        }

        public override void NextBytes(byte[] buffer)
        {
            lock (_gate)
                base.NextBytes(buffer);
        }

        protected override double Sample()
        {
            lock (_gate)
                return base.Sample();
        }
    }
}

internal static class InstanceMemberPolyfills
{
    /// <summary>Same mixed-endian layout as <see cref="Guid.ToByteArray"/>, like the .NET Core 2.1+ member.</summary>
    public static bool TryWriteBytes(this Guid value, Span<byte> destination)
    {
        if (destination.Length < 16)
            return false;

        value.ToByteArray().CopyTo(destination);
        return true;
    }

    public static Span<T> AsSpan<T>(this T[]? array, Range range)
    {
        if (array is null)
        {
            // As in dotnet/runtime: a null array is accepted only with the range 0..0.
            if (!range.Start.Equals(Index.Start) || !range.End.Equals(Index.Start))
                throw new ArgumentNullException(nameof(array));

            return default;
        }

        (int offset, int length) = range.GetOffsetAndLength(array.Length);
        return new Span<T>(array, offset, length);
    }

    public static ReadOnlySpan<T> Trim<T>(this ReadOnlySpan<T> span, ReadOnlySpan<T> trimElements) where T : IEquatable<T>
    {
        if (trimElements.Length == 0)
            return span;

        int start = 0;
        while (start < span.Length && trimElements.IndexOf(span[start]) >= 0)
            start++;

        int end = span.Length - 1;
        while (end >= start && trimElements.IndexOf(span[end]) >= 0)
            end--;

        return span.Slice(start, end - start + 1);
    }

    public static ReadOnlySpan<T> TrimStart<T>(this ReadOnlySpan<T> span, T trimElement) where T : IEquatable<T>
    {
        int start = 0;
        while (start < span.Length && span[start].Equals(trimElement))
            start++;

        return span.Slice(start);
    }

    public static SpanLineEnumerator EnumerateLines(this ReadOnlySpan<char> span) => new(span);
}

/// <summary>
/// Port of System.Text.SpanLineEnumerator from dotnet/runtime (MIT License, .NET Foundation): the separators are CR, LF,
/// CRLF, FF, NEL, LS and PS, and a final (possibly empty) line is always produced.
/// </summary>
internal ref struct SpanLineEnumerator
{
    // CR, FF, NEL, LS, PS, LF (string.NewLineChars in dotnet/runtime)
    private static readonly char[] s_newLineChars = [(char)0x000D, (char)0x000C, (char)0x0085, (char)0x2028, (char)0x2029, (char)0x000A];

    private ReadOnlySpan<char> _remaining;
    private ReadOnlySpan<char> _current;
    private bool _isEnumeratorActive;

    internal SpanLineEnumerator(ReadOnlySpan<char> buffer)
    {
        _remaining = buffer;
        _current = default;
        _isEnumeratorActive = true;
    }

    public readonly ReadOnlySpan<char> Current => _current;

    public readonly SpanLineEnumerator GetEnumerator() => this;

    public bool MoveNext()
    {
        if (!_isEnumeratorActive)
        {
            _current = default;
            return false;
        }

        ReadOnlySpan<char> remaining = _remaining;
        int idx = remaining.IndexOfAny(s_newLineChars);

        if ((uint)idx < (uint)remaining.Length)
        {
            int stride = 1;

            if (remaining[idx] == '\r' && (uint)(idx + 1) < (uint)remaining.Length && remaining[idx + 1] == '\n')
                stride = 2;

            _current = remaining.Slice(0, idx);
            _remaining = remaining.Slice(idx + stride);
        }
        else
        {
            _current = remaining;
            _remaining = default;
            _isEnumeratorActive = false;
        }

        return true;
    }
}
#endif
