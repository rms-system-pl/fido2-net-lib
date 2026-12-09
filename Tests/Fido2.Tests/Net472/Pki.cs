#if NETFRAMEWORK
// Test-only stand-ins for the .NET 5/7 APIs that the tests use to build PKI fixtures (certificate extensions, CRLs,
// DER ECDSA signatures), with the same members so that the shared test sources compile unchanged. The ASN.1 structures
// come from BouncyCastle.Cryptography; signatures still come from the platform key objects (ECDsa/RSA through
// X509SignatureGenerator), so no private key leaves the platform. TestFiles/netframework/pki-builders-net8.tsv pins the
// encodings to what .NET 8 produces.
// DSASignatureFormat is the library's own internal stand-in (visible through InternalsVisibleTo).
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.X509;

using Asn1X509 = Org.BouncyCastle.Asn1.X509;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Fido2NetLib.Tests.Net472
{
    internal static class DsaSignatureFormatShims
    {
        /// <summary>.NET 5+ ECDsa.SignData(data, hashAlgorithm, signatureFormat). .NET Framework signs in IEEE P1363 form.</summary>
        public static byte[] SignData(this ECDsa key, byte[] data, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
        {
            byte[] ieeeP1363 = key.SignData(data, hashAlgorithm);
            return signatureFormat == DSASignatureFormat.IeeeP1363FixedFieldConcatenation ? ieeeP1363 : ToDer(ieeeP1363);
        }

        internal static byte[] ToDer(byte[] ieeeP1363)
        {
            int half = ieeeP1363.Length / 2;
            var r = new BcBigInteger(1, ieeeP1363, 0, half);
            var s = new BcBigInteger(1, ieeeP1363, half, half);

            // No curve order: the values come from the platform's own signature.
            return StandardDsaEncoding.Instance.Encode(null, r, s);
        }
    }

    /// <summary>.NET 7+ X509AuthorityKeyIdentifierExtension: the factory the tests use.</summary>
    internal sealed class X509AuthorityKeyIdentifierExtension : X509Extension
    {
        private X509AuthorityKeyIdentifierExtension(byte[] rawData)
            : base("2.5.29.35", rawData, false)
        {
        }

        public static X509AuthorityKeyIdentifierExtension CreateFromCertificate(X509Certificate2 certificate, bool includeKeyIdentifier, bool includeIssuerAndSerial)
        {
            byte[] keyIdentifier = null;
            Asn1X509.GeneralNames issuer = null;
            BcBigInteger serialNumber = null;

            if (includeKeyIdentifier)
            {
                var subjectKeyIdentifier = certificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>().SingleOrDefault()
                    ?? throw new CryptographicException("The certificate has no Subject Key Identifier extension.");
                keyIdentifier = Convert.FromHexString(subjectKeyIdentifier.SubjectKeyIdentifier);
            }

            if (includeIssuerAndSerial)
            {
                // authorityCertIssuer [1] GeneralNames { directoryName [4] Name }, authorityCertSerialNumber [2]
                issuer = new Asn1X509.GeneralNames(new Asn1X509.GeneralName(ToX509Name(certificate.IssuerName)));
                serialNumber = SerialNumberOf(certificate);
            }

            return new X509AuthorityKeyIdentifierExtension(new Asn1X509.AuthorityKeyIdentifier(keyIdentifier, issuer, serialNumber).GetDerEncoded());
        }

        /// <summary>The name with its original encoding (BouncyCastle keeps the parsed sequence).</summary>
        internal static Asn1X509.X509Name ToX509Name(X500DistinguishedName name) =>
            Asn1X509.X509Name.GetInstance(Asn1Object.FromByteArray(name.RawData));

        /// <summary>The serial number as the certificate stores it (two's complement, big-endian).</summary>
        internal static BcBigInteger SerialNumberOf(X509Certificate2 certificate)
        {
            byte[] serial = certificate.GetSerialNumber();
            Array.Reverse(serial);
            return new BcBigInteger(serial);
        }
    }

    /// <summary>.NET 7+ X509AuthorityInformationAccessExtension: the constructor the tests use.</summary>
    internal sealed class X509AuthorityInformationAccessExtension : X509Extension
    {
        public X509AuthorityInformationAccessExtension(IEnumerable<string> ocspUris, IEnumerable<string> caIssuersUris, bool critical = false)
            : base("1.3.6.1.5.5.7.1.1", Encode(ocspUris, caIssuersUris), critical)
        {
        }

        private static byte[] Encode(IEnumerable<string> ocspUris, IEnumerable<string> caIssuersUris)
        {
            Asn1X509.AccessDescription[] descriptions =
            [
                .. (ocspUris ?? []).Select(static uri => new Asn1X509.AccessDescription(Asn1X509.AccessDescription.IdADOcsp, UriName(uri))),
                .. (caIssuersUris ?? []).Select(static uri => new Asn1X509.AccessDescription(Asn1X509.AccessDescription.IdADCAIssuers, UriName(uri))),
            ];

            return new Asn1X509.AuthorityInformationAccess(descriptions).GetDerEncoded();
        }

        internal static Asn1X509.GeneralName UriName(string uri) =>
            new(Asn1X509.GeneralName.UniformResourceIdentifier, uri);
    }

    /// <summary>.NET 7+ CertificateRevocationListBuilder: the members the tests use.</summary>
    internal sealed class CertificateRevocationListBuilder
    {
        private readonly List<(BcBigInteger Serial, DateTimeOffset RevocationTime)> _entries = [];

        public void AddEntry(X509Certificate2 certificate, DateTimeOffset? revocationTime = null) =>
            _entries.Add((X509AuthorityKeyIdentifierExtension.SerialNumberOf(certificate), revocationTime ?? DateTimeOffset.UtcNow));

        public byte[] Build(X509Certificate2 issuerCertificate, BigInteger crlNumber, DateTimeOffset nextUpdate, HashAlgorithmName hashAlgorithm, RSASignaturePadding rsaSignaturePadding = null, DateTimeOffset? thisUpdate = null)
        {
            X509SignatureGenerator generator = issuerCertificate.GetECDsaPrivateKey() is ECDsa ecdsa
                ? X509SignatureGenerator.CreateForECDsa(ecdsa)
                : X509SignatureGenerator.CreateForRSA(issuerCertificate.GetRSAPrivateKey() ?? throw new ArgumentException("The issuer has no private key."), rsaSignaturePadding ?? RSASignaturePadding.Pkcs1);

            var crl = new X509V2CrlGenerator();
            crl.SetIssuerDN(X509AuthorityKeyIdentifierExtension.ToX509Name(issuerCertificate.SubjectName));
            crl.SetThisUpdate((thisUpdate ?? DateTimeOffset.UtcNow).UtcDateTime);
            crl.SetNextUpdate(nextUpdate.UtcDateTime);

            // Reason 0 (unspecified) adds no entry extension, as on .NET 7+.
            foreach (var (serial, revocationTime) in _entries)
                crl.AddCrlEntry(serial, revocationTime.UtcDateTime, 0);

            // Like .NET 7+: the issuer's key identifier when it has one, otherwise its issuer name and serial.
            // (The byte[] overload of AddExtension wraps the value in a second OCTET STRING, so the structure is passed.)
            bool hasSubjectKeyIdentifier = issuerCertificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Any();
            crl.AddExtension(Asn1X509.X509Extensions.AuthorityKeyIdentifier, false,
                Asn1Object.FromByteArray(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuerCertificate, hasSubjectKeyIdentifier, !hasSubjectKeyIdentifier).RawData));
            crl.AddExtension(Asn1X509.X509Extensions.CrlNumber, false, new Asn1X509.CrlNumber(new BcBigInteger(crlNumber.ToString(CultureInfo.InvariantCulture))));

            return crl.Generate(new PlatformSignatureFactory(generator, hashAlgorithm)).GetEncoded();
        }

        public static X509Extension BuildCrlDistributionPointExtension(IEnumerable<string> uris, bool critical = false)
        {
            // DistributionPoint { distributionPoint [0] { fullName [0] GeneralNames } } per URI.
            Asn1X509.DistributionPoint[] points =
            [
                .. uris.Select(static uri => new Asn1X509.DistributionPoint(
                    new Asn1X509.DistributionPointName(new Asn1X509.GeneralNames(X509AuthorityInformationAccessExtension.UriName(uri))), null, null)),
            ];

            return new X509Extension("2.5.29.31", new Asn1X509.CrlDistPoint(points).GetDerEncoded(), critical);
        }

        /// <summary>Lets BouncyCastle's CRL generator sign through the platform key (X509SignatureGenerator).</summary>
        private sealed class PlatformSignatureFactory : ISignatureFactory
        {
            private readonly X509SignatureGenerator _generator;
            private readonly HashAlgorithmName _hashAlgorithm;

            public PlatformSignatureFactory(X509SignatureGenerator generator, HashAlgorithmName hashAlgorithm)
            {
                _generator = generator;
                _hashAlgorithm = hashAlgorithm;
                AlgorithmDetails = Asn1X509.AlgorithmIdentifier.GetInstance(Asn1Object.FromByteArray(generator.GetSignatureAlgorithmIdentifier(hashAlgorithm)));
            }

            public object AlgorithmDetails { get; }

            public IStreamCalculator<IBlockResult> CreateCalculator() => new Calculator(this);

            private sealed class Calculator : IStreamCalculator<IBlockResult>
            {
                private readonly PlatformSignatureFactory _factory;
                private readonly MemoryStream _stream = new();

                public Calculator(PlatformSignatureFactory factory)
                {
                    _factory = factory;
                }

                public Stream Stream => _stream;

                // MemoryStream.ToArray works after the generator has closed the stream.
                public IBlockResult GetResult() => new SimpleBlockResult(_factory._generator.SignData(_stream.ToArray(), _factory._hashAlgorithm));
            }
        }
    }
}
#endif
