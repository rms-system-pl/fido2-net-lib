#if NETFRAMEWORK
// Test-only shims for .NET Framework (see Documentation/netframework-port.md, section 10): BCL members that the test
// code uses and .NET Framework lacks. The library's own internal polyfills (SHA256.HashData, RandomNumberGenerator.
// GetBytes, Convert.FromHexString, ...) are visible here through InternalsVisibleTo and are not duplicated.
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Org.BouncyCastle.Utilities.IO.Pem;

namespace Fido2NetLib.Tests.Net472
{
    internal static class StaticBclShims
    {
        extension(Convert)
        {
            public static string ToBase64String(ReadOnlySpan<byte> bytes) => Convert.ToBase64String(bytes.ToArray());
        }

        extension(File)
        {
            public static Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Task.FromResult(File.ReadAllText(path));
            }

            public static Task WriteAllTextAsync(string path, string contents, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                File.WriteAllText(path, contents);
                return Task.CompletedTask;
            }
        }

        extension(Directory)
        {
            public static DirectoryInfo CreateTempSubdirectory(string prefix = null) =>
                Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), (prefix ?? string.Empty) + Path.GetRandomFileName()));
        }

        extension(HttpStatusCode)
        {
            public static HttpStatusCode TooManyRequests => (HttpStatusCode)429;
        }

        extension(X509Certificate2 certificate)
        {
            /// <summary>.NET 7+: the serial number as encoded (big-endian); GetSerialNumber is little-endian.</summary>
            public ReadOnlyMemory<byte> SerialNumberBytes
            {
                get
                {
                    byte[] serial = certificate.GetSerialNumber();
                    Array.Reverse(serial);
                    return serial;
                }
            }
        }

        extension(Assert)
        {
            // xunit's span overloads are not in its .NET Framework build.
            public static void Equal(ReadOnlySpan<byte> expected, byte[] actual) => Assert.Equal(expected.ToArray(), actual);
        }
    }

    internal static class InstanceBclShims
    {
        public static void Write(this Stream stream, ReadOnlySpan<byte> buffer)
        {
            byte[] bytes = buffer.ToArray();
            stream.Write(bytes, 0, bytes.Length);
        }

        public static Task WriteAsync(this Stream stream, ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] bytes = buffer.ToArray();
            return stream.WriteAsync(bytes, 0, bytes.Length, cancellationToken);
        }

        public static Task<int> ReadAsync(this Stream stream, Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!System.Runtime.InteropServices.MemoryMarshal.TryGetArray<byte>(buffer, out ArraySegment<byte> segment))
                throw new NotSupportedException("Only array-backed buffers are supported.");

            return stream.ReadAsync(segment.Array, segment.Offset, segment.Count, cancellationToken);
        }

        // Honours the token, so that a listener waiting for a request that never comes cannot hang a test.
        public static Task<string> ReadLineAsync(this TextReader reader, CancellationToken cancellationToken) =>
            reader.ReadLineAsync().WaitAsync(cancellationToken);

        public static TValue GetValueOrDefault<TKey, TValue>(this ConcurrentDictionary<TKey, TValue> dictionary, TKey key) =>
            dictionary.TryGetValue(key, out TValue value) ? value : default;

        public static bool Remove<TKey, TValue>(this ConcurrentDictionary<TKey, TValue> dictionary, TKey key, out TValue value) =>
            dictionary.TryRemove(key, out value);

        public static IOrderedEnumerable<T> Order<T>(this IEnumerable<T> source) => source.OrderBy(static x => x);

        // C# 14 binds array.Reverse() to the in-place MemoryExtensions.Reverse(Span<T>); .NET 10 added
        // Enumerable.Reverse<T>(T[]) to keep the LINQ meaning, and this does the same here.
        public static IEnumerable<T> Reverse<T>(this T[] array) => Enumerable.Reverse(array);

        public static ReadOnlySpan<T> TrimStart<T>(this ReadOnlySpan<T> span, ReadOnlySpan<T> trimElements) where T : IEquatable<T>
        {
            int start = 0;
            while (start < span.Length && trimElements.IndexOf(span[start]) >= 0)
                start++;

            return span.Slice(start);
        }

        public static string GetCertHashString(this X509Certificate certificate, HashAlgorithmName hashAlgorithm)
        {
            if (hashAlgorithm != HashAlgorithmName.SHA256)
                throw new NotSupportedException();

            return Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));
        }

        /// <summary>.NET 5+ format (64-character lines, '\n', no line break after the END line), written by BouncyCastle.</summary>
        public static string ExportCertificatePem(this X509Certificate2 certificate)
        {
            using var text = new StringWriter(System.Globalization.CultureInfo.InvariantCulture) { NewLine = "\n" };
            new PemWriter(text).WriteObject(new PemObject("CERTIFICATE", certificate.RawData));
            return text.ToString().TrimEnd('\n');
        }
    }
}

namespace System.Threading.Tasks
{
    /// <summary>.NET 5+ non-generic TaskCompletionSource: the members the tests use.</summary>
    internal sealed class TaskCompletionSource
    {
        private readonly TaskCompletionSource<object> _inner;

        public TaskCompletionSource() => _inner = new TaskCompletionSource<object>();

        public TaskCompletionSource(TaskCreationOptions creationOptions) => _inner = new TaskCompletionSource<object>(creationOptions);

        public Task Task => _inner.Task;

        public void SetResult() => _inner.SetResult(null);

        public bool TrySetResult() => _inner.TrySetResult(null);

        public bool TrySetCanceled() => _inner.TrySetCanceled();

        public bool TrySetException(Exception exception) => _inner.TrySetException(exception);
    }
}
#endif
