// Old-target polyfill (net472 only); see Documentation/netframework-port.md, D12.
// X509Certificate2Collection.ImportFromPem (.NET 5) for the MDS x5u certificate chain, over BouncyCastle's PEM reader.
#if !NET
#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Utilities.IO.Pem;

namespace Fido2NetLib;

internal static class PemCertificatePolyfills
{
    private const string CertificateLabel = "CERTIFICATE";

    /// <summary>
    /// Imports every PEM block labelled CERTIFICATE, in order. As on .NET 5+, blocks with another label are skipped, and
    /// so are CERTIFICATE blocks with RFC 1421 headers (an encrypted block, for example), which .NET does not recognise
    /// as PEM. Everything else fails closed: the call throws <see cref="CryptographicException"/> and adds nothing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// It throws for a CERTIFICATE block that does not hold a plain X.509 certificate, as .NET 5+ does; a PFX or PKCS#7
    /// blob is refused (see <see cref="X509Polyfills.LoadCertificate"/>). Unlike .NET 5+, which skips them, it also
    /// throws for a malformed PEM block anywhere in the text: a missing or mismatched END line, or content that is not
    /// valid base64.
    /// </para>
    /// <para>
    /// BouncyCastle is more tolerant of the boundary lines than RFC 7468 (any run of dashes, white space around the
    /// label, characters after the END label). A certificate taken from such a block still has to be a plain X.509
    /// certificate, and the caller still validates the chain, so this changes which input is read, not what is trusted.
    /// </para>
    /// </remarks>
    public static void ImportFromPem(this X509Certificate2Collection collection, string certPem)
    {
        if (collection is null)
            throw new ArgumentNullException(nameof(collection));

        if (certPem is null)
            throw new ArgumentNullException(nameof(certPem));

        var added = new List<X509Certificate2>();

        try
        {
            using var reader = new PemReader(new StringReader(certPem));

            while (ReadNext(reader) is PemObject pemObject)
            {
                if (!string.Equals(pemObject.Type, CertificateLabel, StringComparison.Ordinal) || pemObject.Headers.Count != 0)
                    continue;

                X509Certificate2 certificate = X509Polyfills.LoadCertificate(pemObject.Content);
                added.Add(certificate);
                collection.Add(certificate);
            }
        }
        catch
        {
            foreach (X509Certificate2 certificate in added)
            {
                collection.Remove(certificate);
                certificate.Dispose();
            }

            throw;
        }
    }

    /// <summary>The next PEM block, or null at the end; BouncyCastle's IOException becomes a CryptographicException.</summary>
    private static PemObject? ReadNext(PemReader reader)
    {
        try
        {
            return reader.ReadPemObject();
        }
        catch (IOException ex)
        {
            throw new CryptographicException("The PEM data is malformed.", ex);
        }
    }
}
#endif
