// Old-target polyfill (netstandard2.0 / net472 only); see Documentation/netframework-port.md.
#if !NET
#nullable enable
using System;

namespace System.Security.Cryptography.X509Certificates;

internal static class X509Polyfills
{
    /// <summary>
    /// X509ExtensionCollection implements IEnumerable&lt;X509Extension&gt; only on .NET 5+, so LINQ cannot infer the element
    /// type downlevel. Same contract and iteration order as Enumerable.FirstOrDefault(source, predicate).
    /// </summary>
    public static X509Extension? FirstOrDefault(this X509ExtensionCollection source, Func<X509Extension, bool> predicate)
    {
        if (source is null)
            throw new ArgumentNullException(nameof(source));

        if (predicate is null)
            throw new ArgumentNullException(nameof(predicate));

        foreach (X509Extension extension in source)
        {
            if (predicate(extension))
                return extension;
        }

        return null;
    }

    extension(X509Certificate2 certificate)
    {
        /// <summary>The DER encoding of the certificate (.NET 8 RawDataMemory; RawData is a copy downlevel).</summary>
        public ReadOnlyMemory<byte> RawDataMemory => certificate.RawData;
    }

    /// <summary>
    /// Loads a certificate from untrusted bytes. Only plain X.509 certificates are accepted, like
    /// X509CertificateLoader.LoadCertificate on .NET 9+: the X509Certificate2(byte[]) constructor would also parse PFX
    /// and PKCS#7 blobs, and on .NET Framework a PFX import persists its private key in the user profile.
    /// </summary>
    public static X509Certificate2 LoadCertificate(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            throw new CryptographicException("The certificate data is empty.");

        byte[] raw = data.ToArray();
        X509ContentType contentType;

        try
        {
            contentType = X509Certificate2.GetCertContentType(raw);
        }
        catch (ArgumentException ex)
        {
            throw new CryptographicException("Unrecognized certificate data.", ex);
        }

        if (contentType != X509ContentType.Cert)
            throw new CryptographicException($"The data is not a plain X.509 certificate (content type {contentType}).");

        return new X509Certificate2(raw);
    }
}
#endif
