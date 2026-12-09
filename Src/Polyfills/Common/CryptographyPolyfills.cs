// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
// One-shot hashing (HashData, HashSizeInBytes/Bits; .NET 5-7) and RandomNumberGenerator statics (.NET 6), supplied as
// C# 14 extension members so that the call sites stay identical to the net8.0/net10.0 code. Static extension members
// lower to static methods of the containing class, so each receiver type needs its own class.
// Hashing runs on IncrementalHash, which wraps the platform (CAPI) providers on .NET Framework. SHA256.Create() is
// deliberately not used: on .NET Framework it returns SHA256Managed.
#if !NET
#nullable enable
using System;

namespace System.Security.Cryptography;

internal static class Sha1Polyfills
{
    extension(SHA1)
    {
        public static int HashSizeInBits => 160;

        public static int HashSizeInBytes => 20;

        public static byte[] HashData(byte[] source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA1, source);

        public static byte[] HashData(ReadOnlySpan<byte> source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA1, source);

        public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA1, source, destination);
    }
}

internal static class Sha256Polyfills
{
    extension(SHA256)
    {
        public static int HashSizeInBits => 256;

        public static int HashSizeInBytes => 32;

        public static byte[] HashData(byte[] source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA256, source);

        public static byte[] HashData(ReadOnlySpan<byte> source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA256, source);

        public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA256, source, destination);
    }
}

internal static class Sha384Polyfills
{
    extension(SHA384)
    {
        public static int HashSizeInBits => 384;

        public static int HashSizeInBytes => 48;

        public static byte[] HashData(byte[] source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA384, source);

        public static byte[] HashData(ReadOnlySpan<byte> source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA384, source);

        public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA384, source, destination);
    }
}

internal static class Sha512Polyfills
{
    extension(SHA512)
    {
        public static int HashSizeInBits => 512;

        public static int HashSizeInBytes => 64;

        public static byte[] HashData(byte[] source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA512, source);

        public static byte[] HashData(ReadOnlySpan<byte> source) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA512, source);

        public static int HashData(ReadOnlySpan<byte> source, Span<byte> destination) => HashPolyfillHelper.Hash(HashAlgorithmName.SHA512, source, destination);
    }
}

internal static class RandomNumberGeneratorPolyfills
{
    extension(RandomNumberGenerator)
    {
        /// <summary>Fills a new array with cryptographically strong random bytes (platform CSPRNG).</summary>
        public static byte[] GetBytes(int count)
        {
            if (count < 0)
                throw new ArgumentOutOfRangeException(nameof(count), count, "Non-negative number required.");

            byte[] bytes = new byte[count];

            // RNGCryptoServiceProvider on .NET Framework.
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }

            return bytes;
        }

        /// <summary>Fills a span with cryptographically strong random bytes (platform CSPRNG).</summary>
        public static void Fill(Span<byte> data)
        {
            byte[] bytes = GetBytes(data.Length);
            bytes.CopyTo(data);
            Array.Clear(bytes, 0, bytes.Length);
        }
    }
}

internal static class HashPolyfillHelper
{
    public static byte[] Hash(HashAlgorithmName name, byte[] source)
    {
        if (source is null)
            throw new ArgumentNullException(nameof(source));

        using IncrementalHash hash = IncrementalHash.CreateHash(name);
        hash.AppendData(source);
        return hash.GetHashAndReset();
    }

    public static byte[] Hash(HashAlgorithmName name, ReadOnlySpan<byte> source)
    {
        byte[] copy = source.ToArray();

        try
        {
            return Hash(name, copy);
        }
        finally
        {
            Array.Clear(copy, 0, copy.Length);
        }
    }

    public static int Hash(HashAlgorithmName name, ReadOnlySpan<byte> source, Span<byte> destination)
    {
        byte[] digest = Hash(name, source);

        if (destination.Length < digest.Length)
            throw new ArgumentException("Destination is too short.", nameof(destination));

        digest.CopyTo(destination);
        return digest.Length;
    }
}
#endif
