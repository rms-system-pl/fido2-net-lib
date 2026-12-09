// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
// System.Buffers.Text.Base64.IsValid (.NET 8) with the .NET 8 rules: the whitespace characters ' ', '\t', '\r' and
// '\n' are ignored anywhere, '=' padding (at most two) only at the end with whitespace allowed in between, and the
// significant length including padding must be a multiple of 4. Like .NET 8, non-zero unused bits ("AB==") are not
// rejected.
// System.Memory's Base64.DecodeFromUtf8 stops at the first whitespace byte (InvalidData), whereas .NET 8 skips
// whitespace. DecodeFromUtf8SkippingWhitespace gives the old target the .NET 8 decoding result for the input that
// Base64.IsValid accepts; it is called from a narrow #if in Base64UrlConverter.
#if !NET
#nullable enable
using System;

namespace System.Buffers.Text;

internal static class Base64Polyfills
{
    extension(Base64)
    {
        public static bool IsValid(ReadOnlySpan<byte> base64TextUtf8) => Validator.IsValid(base64TextUtf8, out _);

        public static bool IsValid(ReadOnlySpan<byte> base64TextUtf8, out int decodedLength) => Validator.IsValid(base64TextUtf8, out decodedLength);

        public static bool IsValid(ReadOnlySpan<char> base64Text) => Validator.IsValid(base64Text, out _);

        public static bool IsValid(ReadOnlySpan<char> base64Text, out int decodedLength) => Validator.IsValid(base64Text, out decodedLength);
    }

    /// <summary>Decodes standard Base64 after removing the four whitespace characters, as .NET 8's decoder does.</summary>
    public static OperationStatus DecodeFromUtf8SkippingWhitespace(ReadOnlySpan<byte> utf8, Span<byte> bytes, out int bytesWritten)
    {
        byte[] compact = new byte[utf8.Length];
        int length = 0;

        foreach (byte c in utf8)
        {
            if (!Validator.IsWhiteSpace(c))
                compact[length++] = c;
        }

        return Base64.DecodeFromUtf8(compact.AsSpan(0, length), bytes, out _, out bytesWritten);
    }

    private static class Validator
    {
        public static bool IsWhiteSpace(int c) => c is ' ' or '\t' or '\r' or '\n';

        public static bool IsValid(ReadOnlySpan<byte> text, out int decodedLength)
        {
            int length = 0;
            int padding = 0;
            int i = 0;

            for (; i < text.Length; i++)
            {
                byte c = text[i];

                if (IsBase64Char(c))
                {
                    length++;
                    continue;
                }

                if (IsWhiteSpace(c))
                    continue;

                if (c == '=')
                    break;

                decodedLength = 0;
                return false;
            }

            for (; i < text.Length; i++)
            {
                byte c = text[i];

                if (c == '=')
                {
                    if (padding >= 2)
                    {
                        decodedLength = 0;
                        return false;
                    }

                    padding++;
                }
                else if (!IsWhiteSpace(c))
                {
                    decodedLength = 0;
                    return false;
                }
            }

            return Finish(length, padding, out decodedLength);
        }

        public static bool IsValid(ReadOnlySpan<char> text, out int decodedLength)
        {
            int length = 0;
            int padding = 0;
            int i = 0;

            for (; i < text.Length; i++)
            {
                char c = text[i];

                if (IsBase64Char(c))
                {
                    length++;
                    continue;
                }

                if (IsWhiteSpace(c))
                    continue;

                if (c == '=')
                    break;

                decodedLength = 0;
                return false;
            }

            for (; i < text.Length; i++)
            {
                char c = text[i];

                if (c == '=')
                {
                    if (padding >= 2)
                    {
                        decodedLength = 0;
                        return false;
                    }

                    padding++;
                }
                else if (!IsWhiteSpace(c))
                {
                    decodedLength = 0;
                    return false;
                }
            }

            return Finish(length, padding, out decodedLength);
        }

        private static bool IsBase64Char(int c) => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/';

        private static bool Finish(int length, int padding, out int decodedLength)
        {
            int total = length + padding;

            if (total % 4 != 0)
            {
                decodedLength = 0;
                return false;
            }

            decodedLength = ((total >> 2) * 3) - padding;
            return true;
        }
    }
}
#endif
