#if NETFRAMEWORK
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using fido2_net_lib.Test;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;

namespace Fido2NetLib.Tests.Net472;

/// <summary>
/// Tests of the .NET Framework replacements for platform behaviour (Documentation/netframework-port.md). They run on
/// .NET Framework only; the expected results in TestFiles/netframework were recorded on net8.0 (ECDSA, RSA) and with
/// libsodium through NSec.Cryptography (Ed25519).
/// </summary>
public class NetFrameworkPortTests
{
    // Microsoft Windows Production PCA 2026 RSA2048-SHA256, issued by Microsoft Root Certificate Authority 2010, a root
    // that ships in the Windows root store. Public certificate, valid 2026-08-04 to 2031-08-04.
    private const string WindowsTrustedIntermediate =
        "MIIFxzCCA6+gAwIBAgITMwAAAB7pNSvshgFUFQAAAAAAHjANBgkqhkiG9w0BAQsFADCBiDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAO" +
        "BgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMpTWljcm9zb2Z0IFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9y" +
        "aXR5IDIwMTAwHhcNMjYwODA0MTkzOTE1WhcNMzEwODA0MTk0OTE1WjBsMQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMT0w" +
        "OwYDVQQDEzRNaWNyb3NvZnQgV2luZG93cyBQcm9kdWN0aW9uIFBDQSAyMDI2IFJTQTIwNDgtU0hBMjU2MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC" +
        "AQEApMZe82jAXg4ate5zqU+Tj14yuORQ6z7lETN2fqGvoqQcclelvX7NSXJxtDc0QpW5DPMa9aUEVFS73cxbfJeReeFcfHH1kltXrzQVIEiAEISP67hKXR6/" +
        "si4JNrb++FxDPcJg11OI37SSubSkZBD+S2c/uQtajuykrizFWjL0oXfYqkCcYUn8SjdOp6TuojJzMgn0B711x5vywd/cVf4mm/3k2IDPqfJWC75+5jGiL4+7" +
        "eKZBjck52f+iiWP1ahwniuPd3s1kemrW13xJe5Qs6vrDT67866ETsr/zgtGVI5dOQCxQ04qn82LnSx1RWcsc7Rl/7Dqja+QCJGkHT9a+5QIDAQABo4IBQzCC" +
        "AT8wEAYJKwYBBAGCNxUBBAMCAQAwHQYDVR0OBBYEFOfKJCr66qKUtVoWB+Zqacw1k3C8MBkGCSsGAQQBgjcUAgQMHgoAUwB1AGIAQwBBMAsGA1UdDwQEAwIB" +
        "hjAPBgNVHRMBAf8EBTADAQH/MB8GA1UdIwQYMBaAFNX2VsuP6KJcYmjRPZSQW9fOmhjEMFYGA1UdHwRPME0wS6BJoEeGRWh0dHA6Ly9jcmwubWljcm9zb2Z0" +
        "LmNvbS9wa2kvY3JsL3Byb2R1Y3RzL01pY1Jvb0NlckF1dF8yMDEwLTA2LTIzLmNybDBaBggrBgEFBQcBAQROMEwwSgYIKwYBBQUHMAKGPmh0dHA6Ly93d3cu" +
        "bWljcm9zb2Z0LmNvbS9wa2kvY2VydHMvTWljUm9vQ2VyQXV0XzIwMTAtMDYtMjMuY3J0MA0GCSqGSIb3DQEBCwUAA4ICAQBhPerrXYM3sv/O84BFY9gQykq2" +
        "S3T3Wi110PtO80dBsZsFfkuuWCeY4oD6LbLJ4NxgVc6asZsBo/Xtsz76ZNK5ezeqN+ieuFaj1GaAA3G7ZvayOMrtHVwnyUbTZ1qdlG1qnOe4xRBji+BnFnZf" +
        "fB0OnqR4Fl6Ydkjx8VxbarZq8Dsf9A8IaiNyr5+ZLnNyeDWiVLJNv7f+Q7+3009BzpckNy4Z4adeaKkYFM8pF6w2JCQsaq6kztfO3iXmPr5bvbFju/KnZOwF" +
        "fSruARIWg5AhANYPaZjZMWSvQES/Ez/dQCzA7xxWwAeCLkqw7BP/I+g7V2c0c8UYMROXE5iztChSTymTVeHPEcmr2GnFhll8mSbshwdnNi/a4rzFF5gWcfFV" +
        "h3o7q0WL7Qpfd0XgimYFBP/FkxrmA+akK9mC1/5SRCSNe0IZQqmtBIyA2yD3E4ijyUAvrRHl42mFRE8+MHOi4+GWcPt8CWkIJbPE59aUzrw8gZTDMgEcx2Wc" +
        "onLvTbpG+k1Dv6W6Dd/GoUMJo3x9WKexkiApSs/twhj9UguA3LGa2pQBj2YrRk8I73j0f805QdWPwrOLRYmGggJXvY2+GLiNltRAAN7PYv5c4owHpkLNjYo/" +
        "ZwIwMe20aQ3MDI5LSEjZxDgZPR3Uu72jThVgzlxOjrKeKiBdfmXTQYSNLg==";

    private static readonly DateTime s_windowsTrustedVerificationTime = new(2027, 6, 1, 0, 0, 0, DateTimeKind.Utc);

    // ---- Certificate chains (LegacyX509Chain; netframework-port.md, D4) ----

    [Fact]
    public void CustomRootTrust_AcceptsChainToConfiguredRoot()
    {
        using Pki pki = Pki.Create("accept");
        using LegacyX509Chain chain = StrictChain(pki.Root);
        chain.ChainPolicy.ExtraStore.Add(pki.Intermediate);

        Assert.True(chain.Build(pki.Leaf));
        Assert.Equal(3, chain.ChainElements.Count);
        Assert.Equal(pki.Root.Thumbprint, chain.ChainElements[2].Certificate.Thumbprint);
    }

    [Fact]
    public void CustomRootTrust_RejectsForeignRoot()
    {
        using Pki pki = Pki.Create("foreign");
        using Pki other = Pki.Create("other");
        using LegacyX509Chain chain = StrictChain(other.Root);
        chain.ChainPolicy.ExtraStore.Add(pki.Intermediate);
        chain.ChainPolicy.ExtraStore.Add(pki.Root);

        Assert.False(chain.Build(pki.Leaf));
    }

    [Fact]
    public void CustomRootTrust_RejectsSelfSignedLeaf()
    {
        using Pki pki = Pki.Create("self-signed");
        using LegacyX509Chain chain = StrictChain(pki.Root);

        Assert.False(chain.Build(pki.SelfSignedLeaf));
    }

    [Fact]
    public void CustomRootTrust_RejectsPartialChain()
    {
        using Pki pki = Pki.Create("partial");
        using LegacyX509Chain chain = StrictChain(pki.Root);

        // The intermediate is missing, and nothing may be downloaded to fill the gap.
        Assert.False(chain.Build(pki.Leaf));
    }

    [Fact]
    public void CustomRootTrust_RejectsExpiredLeaf_WithNet8StyleStatusText()
    {
        using Pki pki = Pki.Create("expired");
        using LegacyX509Chain chain = StrictChain(pki.Root);
        chain.ChainPolicy.ExtraStore.Add(pki.Intermediate);

        Assert.False(chain.Build(pki.ExpiredLeaf));

        X509ChainStatus[] status = chain.ChainStatus;
        Assert.Contains(status, static s => s.Status == X509ChainStatusFlags.NotTimeValid);
        // .NET Framework ends each status text with a line break; .NET 5+ does not, and neither does the stand-in.
        Assert.All(status, static s => Assert.False(s.StatusInformation.EndsWith("\n", StringComparison.Ordinal)));
    }

    [Fact]
    public void CustomRootTrust_RejectsLookAlikeIntermediate()
    {
        using Pki pki = Pki.Create("look-alike");
        using Pki impostor = Pki.Create("look-alike"); // the same names, other keys

        using (LegacyX509Chain chain = StrictChain(pki.Root))
        {
            chain.ChainPolicy.ExtraStore.Add(impostor.Intermediate);
            Assert.False(chain.Build(pki.Leaf));
        }

        // With the genuine intermediate available as well, the chain is built through it.
        using (LegacyX509Chain chain = StrictChain(pki.Root))
        {
            chain.ChainPolicy.ExtraStore.Add(impostor.Intermediate);
            chain.ChainPolicy.ExtraStore.Add(pki.Intermediate);
            Assert.True(chain.Build(pki.Leaf));
            Assert.Equal(pki.Intermediate.RawData, chain.ChainElements[1].Certificate.RawData);
        }
    }

    [Fact]
    public void ChainTrustedOnlyByWindows_IsRejectedUnlessItsRootIsConfigured()
    {
        using var intermediate = new X509Certificate2(Convert.FromBase64String(WindowsTrustedIntermediate));
        using Pki unrelated = Pki.Create("unrelated");

        // Precondition: with the platform's trust, the chain is valid, so its root is in the Windows root store.
        using (var system = new LegacyX509Chain())
        {
            system.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            system.ChainPolicy.DisableCertificateDownloads = true;
            system.ChainPolicy.VerificationTime = s_windowsTrustedVerificationTime;
            Assert.True(system.Build(intermediate), "Microsoft Root Certificate Authority 2010 must be in the Windows root store for this test.");
        }

        using (LegacyX509Chain strict = StrictChain(unrelated.Root))
        {
            strict.ChainPolicy.VerificationTime = s_windowsTrustedVerificationTime;
            Assert.False(strict.Build(intermediate));
        }

        // An empty anchor list must not fall back to the Windows root store either.
        using (var empty = new LegacyX509Chain())
        {
            empty.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            empty.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            empty.ChainPolicy.DisableCertificateDownloads = true;
            empty.ChainPolicy.VerificationTime = s_windowsTrustedVerificationTime;
            Assert.False(empty.Build(intermediate));
        }

        Assert.False(CryptoUtils.ValidateTrustChain([intermediate], [unrelated.Root]));
        Assert.False(CryptoUtils.ValidateTrustChain([intermediate], []));
    }

    [Fact]
    public void ValidateTrustChain_AcceptsDeclaredRootOrIntermediate_AndRejectsOthers()
    {
        using Pki pki = Pki.Create("anchors");
        using Pki other = Pki.Create("anchors-other");

        Assert.True(CryptoUtils.ValidateTrustChain([pki.Leaf, pki.Intermediate], [pki.Root]));
        Assert.True(CryptoUtils.ValidateTrustChain([pki.Leaf], [pki.Intermediate]));
        Assert.True(CryptoUtils.ValidateTrustChain([pki.Leaf, pki.Intermediate, pki.Root], [pki.Intermediate]));
        Assert.False(CryptoUtils.ValidateTrustChain([pki.Leaf, pki.Intermediate, pki.Root], [other.Root]));
        Assert.False(CryptoUtils.ValidateTrustChain([pki.SelfSignedLeaf], [pki.Root]));
        Assert.False(CryptoUtils.ValidateTrustChain([pki.ExpiredLeaf, pki.Intermediate], [pki.Root]));
    }

    [Fact]
    public void UnsupportedChainPolicies_AreRefused()
    {
        using Pki pki = Pki.Create("policies");

        using (var revocation = StrictChain(pki.Root))
        {
            revocation.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            Assert.Throws<NotSupportedException>(() => revocation.Build(pki.Leaf));
        }

        using (var downloads = StrictChain(pki.Root))
        {
            downloads.ChainPolicy.DisableCertificateDownloads = false;
            Assert.Throws<NotSupportedException>(() => downloads.Build(pki.Leaf));
        }

        using (var flags = StrictChain(pki.Root))
        {
            flags.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
            Assert.Throws<NotSupportedException>(() => flags.Build(pki.Leaf));
        }
    }

    // ---- Signatures and keys (netframework-port.md, D6 and D7) ----

    [Fact]
    public void Ed25519_AcceptsWhatLibsodiumAccepts_ExceptKeysWithASmallOrderComponent()
    {
        var mismatches = new List<string>();
        int count = 0;

        foreach (string[] v in ReadVectors("ed25519-edge-vectors.tsv"))
        {
            count++;
            string id = v[0], group = v[1];
            string actual;

            try
            {
                CredentialPublicKey key = Fido2Tests.MakeCredentialPublicKey(COSE.KeyType.OKP, COSE.Algorithm.EdDSA, COSE.EllipticCurve.Ed25519, Convert.FromHexString(v[2]));
                actual = key.Verify(Convert.FromHexString(v[3]), Convert.FromHexString(v[4])) ? "ACCEPT" : "reject";
            }
            catch (FormatException)
            {
                actual = "FormatException";
            }

            // libsodium accepts signatures under a public key with a small-order component when the cofactorless
            // equation holds; the old target never accepts such a key. Everything else must agree with libsodium.
            string expected = v[5] != "ok"
                ? "FormatException"
                : v[6] == "ACCEPT" && group is not ("mixedorder-A" or "mixedA-mixedR") ? "ACCEPT" : "reject";

            if (actual != expected)
                mismatches.Add($"{id}: expected {expected}, got {actual}");
        }

        Assert.Equal(176, count);
        Assert.Empty(mismatches);
    }

    [Fact]
    public void EcdsaDerSignatures_VerifyAsOnNet8_ExceptNegativeIntegers()
    {
        var mismatches = new List<string>();
        int count = 0;
        int stricter = 0;

        foreach (string[] v in ReadVectors("ecdsa-der-vectors.tsv"))
        {
            count++;
            string id = v[0], kind = v[1], expected = v[8];

            // D7: net8 accepts an INTEGER whose top bit is set without a 0x00 sign pad (a negative number in DER) when
            // it fits the field. BouncyCastle's strict decoding rejects it; nothing net8 rejects is accepted.
            if (expected.EndsWith("true", StringComparison.Ordinal) && HasNegativeInteger(Convert.FromBase64String(v[7])))
            {
                expected = expected.Substring(0, expected.Length - "true".Length) + "false";
                stricter++;
            }
            var parameters = new ECParameters
            {
                Curve = ECCurve.CreateFromFriendlyName(v[2]),
                Q = new ECPoint { X = Convert.FromBase64String(v[4]), Y = Convert.FromBase64String(v[5]) },
            };
            string actual;

            try
            {
                using ECDsa key = CngKeyPolyfills.CreateECDsa(parameters);
                bool verified = key.VerifyData(Convert.FromBase64String(v[6]), Convert.FromBase64String(v[7]), new HashAlgorithmName(v[3]), DSASignatureFormat.Rfc3279DerSequence);
                actual = (kind == "ecimport" ? "imported;" : string.Empty) + (verified ? "true" : "false");
            }
            catch (Exception ex)
            {
                actual = "exc:" + ex.GetType().Name;
            }

            if (actual != expected)
                mismatches.Add($"{id}: expected {expected}, got {actual}");
        }

        Assert.Equal(436, count);
        Assert.Equal(7, stricter);
        Assert.Empty(mismatches);

        // A DER signature as net8 reads it: one SEQUENCE of two minimally encoded INTEGERs.
        static bool HasNegativeInteger(byte[] signature)
        {
            try
            {
                AsnReader sequence = new AsnReader(signature, AsnEncodingRules.DER).ReadSequence();
                return sequence.ReadIntegerBytes().Span[0] >= 0x80 || sequence.ReadIntegerBytes().Span[0] >= 0x80;
            }
            catch (AsnContentException)
            {
                return false;
            }
        }
    }

    [Fact]
    public void EcdsaDerSignatures_LongerThanTheLargestValidEncoding_AreRefusedBeforeParsing()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] data = Encoding.UTF8.GetBytes("netframework-port");
        byte[] der = key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        Assert.True(key.VerifyData(data, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        // 200,000 nested indefinite-length SEQUENCEs: a recursive ASN.1 parser would exhaust the stack (an uncatchable
        // StackOverflowException) instead of returning false.
        byte[] nested = new byte[400_000];
        for (int i = 0; i < nested.Length; i += 2)
        {
            nested[i] = 0x30;
            nested[i + 1] = 0x80;
        }

        Assert.False(key.VerifyData(data, nested, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        Assert.False(EcdsaDerSignature.TryConvertToIeeeP1363(key, nested, out _));

        // A valid signature with one byte too many is refused as well.
        Assert.False(key.VerifyData(data, [.. der, 0x00], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        Assert.False(key.VerifyData(data, [], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    [Fact]
    public void RsaSignatures_VerifyExactlyAsOnNet8()
    {
        var mismatches = new List<string>();
        int count = 0;

        foreach (string[] v in ReadVectors("rsa-vectors.tsv"))
        {
            count++;
            string id = v[0], kind = v[1], expected = v[8];
            string actual;

            try
            {
                using RSA key = CngKeyPolyfills.CreateRsa(new RSAParameters { Modulus = Convert.FromBase64String(v[2]), Exponent = Convert.FromBase64String(v[3]) });
                RSASignaturePadding padding = v[5] == "pss" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                bool verified = key.VerifyData(Convert.FromBase64String(v[6]), Convert.FromBase64String(v[7]), new HashAlgorithmName(v[4]), padding);
                actual = (kind == "rsaimport" ? "imported;" : string.Empty) + (verified ? "true" : "false");
            }
            catch (Exception ex)
            {
                actual = "exc:" + ex.GetType().Name;
            }

            if (actual != expected)
                mismatches.Add($"{id}: expected {expected}, got {actual}");
        }

        Assert.Equal(89, count);
        Assert.Empty(mismatches);
    }

    [Fact]
    public void RsaCredentialKeys_AreRsaCng_AndDoNotDependOnRsaCreate()
    {
        using var signer = new RSACng(2048);
        byte[] data = Encoding.UTF8.GetBytes("netframework-port");
        byte[] signature = signer.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        RSAParameters publicKey = signer.ExportParameters(false);

        // RSA.Create() is RSACryptoServiceProvider in a default .NET Framework process, which cannot verify PSS.
        TestEnvironment.UseRsaCryptoServiceProviderForRsaCreate();

        try
        {
            CredentialPublicKey key = Fido2Tests.MakeCredentialPublicKey(COSE.KeyType.RSA, COSE.Algorithm.PS256, publicKey.Modulus, publicKey.Exponent);
            Assert.IsType<RSACng>(key._rsa);
            Assert.True(key.Verify(data, signature));
        }
        finally
        {
            TestEnvironment.UseRsaCngForRsaCreate();
        }
    }

    [Fact]
    public void EcCredentialKeys_AreEcdsaCng()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECPoint q = ecdsa.ExportParameters(false).Q;

        CredentialPublicKey key = Fido2Tests.MakeCredentialPublicKey(COSE.KeyType.EC2, COSE.Algorithm.ES256, COSE.EllipticCurve.P256, q.X, q.Y);

        Assert.IsType<ECDsaCng>(key._ecdsa);
    }

    [Theory]
    [InlineData("nistP256", COSE.Algorithm.ES256, COSE.EllipticCurve.P256)]
    [InlineData("nistP384", COSE.Algorithm.ES384, COSE.EllipticCurve.P384)]
    [InlineData("nistP521", COSE.Algorithm.ES512, COSE.EllipticCurve.P521)]
    [InlineData("secP256k1", COSE.Algorithm.ES256K, COSE.EllipticCurve.P256K)]
    public void EcCurves_OfCertificateKeys_AreIdentified(string curveName, COSE.Algorithm alg, COSE.EllipticCurve expected)
    {
        // .NET Framework exports a named curve without its OID value; the curve must still be recognised.
        using ECDsa ecdsa = ECDsa.Create(ECCurve.CreateFromFriendlyName(curveName));
        using X509Certificate2 certificate = new CertificateRequest("CN=curve", ecdsa, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));

        var key = new CredentialPublicKey(certificate, alg);

        Assert.Equal(expected, (COSE.EllipticCurve)(int)key._cpk[COSE.KeyTypeParameter.Crv]!);
        Assert.Equal(expected, ecdsa.ExportParameters(false).Curve.ToCoseCurve());
    }

    // ---- Parsing untrusted input (netframework-port.md, D8, D12 and section 8.1) ----

    [Fact]
    public void CertificatesFromAttestationData_MustBePlainX509()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 certificate = new CertificateRequest("CN=pfx", ecdsa, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));

        // A PKCS#12 blob holding only the certificate: a format X509Certificate2's constructor would accept.
        using var publicOnly = new X509Certificate2(certificate.RawData);
        var ex = Assert.Throws<Fido2VerificationException>(() => X509CertificateHelper.CreateFromRawData(publicOnly.Export(X509ContentType.Pkcs12)));
        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);

        using X509Certificate2 loaded = X509CertificateHelper.CreateFromRawData(certificate.RawData);
        Assert.Equal(certificate.Thumbprint, loaded.Thumbprint);
    }

    [Fact]
    public void ImportFromPem_ImportsCertificatesOnly_AndRefusesOtherContentInCertificateBlocks()
    {
        using Pki pki = Pki.Create("pem");

        var collection = new X509Certificate2Collection();
        collection.ImportFromPem(Pem("CERTIFICATE", pki.Leaf.RawData) + Pem("PRIVATE KEY", [1, 2, 3, 4]) + Pem("CERTIFICATE", pki.Intermediate.RawData));
        Assert.Equal(2, collection.Count);
        Assert.Equal(pki.Leaf.Thumbprint, collection[0].Thumbprint);
        Assert.Equal(pki.Intermediate.Thumbprint, collection[1].Thumbprint);

        // A PFX inside a CERTIFICATE block is refused, and nothing is added.
        using var publicOnlyRoot = new X509Certificate2(pki.Root.RawData);
        var refused = new X509Certificate2Collection();
        string withPfx = Pem("CERTIFICATE", pki.Leaf.RawData) + Pem("CERTIFICATE", publicOnlyRoot.Export(X509ContentType.Pkcs12));
        Assert.Throws<CryptographicException>(() => refused.ImportFromPem(withPfx));
        Assert.Empty(refused);
    }

    [Fact]
    public void ImportFromPem_SkipsWhatNet8Skips()
    {
        using Pki pki = Pki.Create("pem-skip");
        string leaf = Pem("CERTIFICATE", pki.Leaf.RawData);

        // Text that is not PEM, and text around the blocks.
        var collection = new X509Certificate2Collection();
        collection.ImportFromPem("this is not a PEM file");
        Assert.Empty(collection);

        collection.ImportFromPem("subject=CN=pem-skip Leaf\nissuer=CN=pem-skip Intermediate\n" + leaf + "trailing text\n");
        Assert.Equal(pki.Leaf.Thumbprint, Assert.Single(collection.Cast<X509Certificate2>()).Thumbprint);

        // Other labels (the label is case-sensitive), and a CERTIFICATE block with RFC 1421 headers.
        var skipped = new X509Certificate2Collection();
        skipped.ImportFromPem(
            Pem("TRUSTED CERTIFICATE", pki.Root.RawData) +
            Pem("certificate", pki.Root.RawData) +
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
            Convert.ToBase64String(pki.Root.RawData, Base64FormattingOptions.InsertLineBreaks) + "\n-----END CERTIFICATE-----\n" +
            leaf);
        Assert.Equal(pki.Leaf.Thumbprint, Assert.Single(skipped.Cast<X509Certificate2>()).Thumbprint);
    }

    [Fact]
    public void ImportFromPem_MatchesNet8_ExceptForTheDocumentedEnvelopeCases()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 a = new CertificateRequest("CN=A", key, HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using X509Certificate2 b = new CertificateRequest("CN=B", key, HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var publicOnly = new X509Certificate2(a.RawData);
        string A = Convert.ToBase64String(a.RawData), B = Convert.ToBase64String(b.RawData);
        string pfx = Convert.ToBase64String(publicOnly.Export(X509ContentType.Pkcs12));

        string Wrap(string s, string nl = "\n") =>
            string.Join(nl, Enumerable.Range(0, (s.Length + 63) / 64).Select(i => s.Substring(i * 64, Math.Min(64, s.Length - (i * 64)))));
        string Block(string label, string base64, string nl = "\n") =>
            $"-----BEGIN {label}-----{nl}{Wrap(base64, nl)}{nl}-----END {label}-----{nl}";

        // Outcomes: the certificates imported (A, B), "0" for none, "throws" for CryptographicException. The net8 column
        // was recorded with X509Certificate2Collection.ImportFromPem on .NET 8 (netframework-port.md, 8.8).
        (string Name, string Pem, string Net8, string Net472)[] cases =
        [
            ("single", Block("CERTIFICATE", A), "A", "A"),
            ("chain of two", Block("CERTIFICATE", A) + Block("CERTIFICATE", B), "A+B", "A+B"),
            ("CRLF line endings", Block("CERTIFICATE", A, "\r\n"), "A", "A"),
            ("base64 on one line", $"-----BEGIN CERTIFICATE-----\n{A}\n-----END CERTIFICATE-----", "A", "A"),
            ("no line break before END", $"-----BEGIN CERTIFICATE-----\n{A}-----END CERTIFICATE-----", "A", "A"),
            ("text around", "subject=CN=A\n" + Block("CERTIFICATE", A) + "trailer\n", "A", "A"),
            ("other label first", Block("PUBLIC KEY", "AQIDBA==") + Block("CERTIFICATE", A), "A", "A"),
            ("lower-case label", Block("certificate", A), "0", "0"),
            ("TRUSTED CERTIFICATE", Block("TRUSTED CERTIFICATE", A), "0", "0"),
            ("headers in block", $"-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n{Wrap(A)}\n-----END CERTIFICATE-----\n", "0", "0"),
            ("tab-indented base64", $"-----BEGIN CERTIFICATE-----\n\t{Wrap(A, "\n\t")}\n-----END CERTIFICATE-----\n", "A", "A"),
            ("empty text", "", "0", "0"),
            ("not PEM", "this is not a PEM file", "0", "0"),
            ("certificate block with PFX", Block("CERTIFICATE", pfx), "throws", "throws"),
            ("certificate block with garbage DER", Block("CERTIFICATE", "AAAA"), "throws", "throws"),

            // Stricter: a malformed block fails the whole import instead of being skipped.
            ("missing END", $"-----BEGIN CERTIFICATE-----\n{Wrap(A)}\n", "0", "throws"),
            ("mismatched END label", $"-----BEGIN CERTIFICATE-----\n{Wrap(A)}\n-----END X509 CERTIFICATE-----\n", "0", "throws"),
            ("invalid base64 character", Block("CERTIFICATE", "*" + A.Substring(1)), "0", "throws"),
            ("invalid base64 length", Block("CERTIFICATE", A + "A"), "0", "throws"),
            ("malformed block, then valid", Block("CERTIFICATE", "AA*A") + Block("CERTIFICATE", B), "B", "throws"),
            ("valid, then malformed other label", Block("CERTIFICATE", A) + Block("PRIVATE KEY", "AAAAA"), "A", "throws"),
            ("text ending in dashes", Block("CERTIFICATE", A) + "end -----", "A", "throws"),
            ("padding inside base64", Block("CERTIFICATE", "AA==" + A), "0", "throws"),

            // More tolerant boundary lines: the certificate is read, and still has to be X.509 and pass chain validation.
            ("six dashes", $"------BEGIN CERTIFICATE------\n{Wrap(A)}\n------END CERTIFICATE------\n", "0", "A"),
            ("four dashes", $"----BEGIN CERTIFICATE----\n{Wrap(A)}\n----END CERTIFICATE----\n", "0", "A"),
            ("no white space before BEGIN", "x" + Block("CERTIFICATE", A), "0", "A"),
            ("two spaces before the label", $"-----BEGIN  CERTIFICATE-----\n{Wrap(A)}\n-----END CERTIFICATE-----\n", "0", "A"),
            ("characters after the END label", $"-----BEGIN CERTIFICATE-----\n{Wrap(A)}\n-----END CERTIFICATEXYZ-----\n", "0", "A"),
            ("text glued to the END line", $"-----BEGIN CERTIFICATE-----\n{Wrap(A)}\n-----END CERTIFICATE-----x\n" + Block("CERTIFICATE", B), "B", "A+B"),
            ("vertical tab in base64", $"-----BEGIN CERTIFICATE-----\n{Wrap(A, "\v\n")}\n-----END CERTIFICATE-----\n", "0", "A"),
        ];

        var mismatches = new List<string>();

        foreach (var (name, pem, _, net472) in cases)
        {
            var collection = new X509Certificate2Collection();
            string actual;

            try
            {
                collection.ImportFromPem(pem);
                actual = collection.Count == 0 ? "0" : string.Join("+", collection.Cast<X509Certificate2>().Select(static c => c.GetNameInfo(X509NameType.SimpleName, false)));
            }
            catch (CryptographicException)
            {
                actual = collection.Count == 0 ? "throws" : $"throws, {collection.Count} left";
            }

            if (actual != net472)
                mismatches.Add($"{name}: expected {net472}, got {actual}");
        }

        Assert.Empty(mismatches);
        Assert.Equal(15, cases.Count(static c => c.Net8 == c.Net472));
    }

    [Theory]
    [InlineData("missing END line", "-----BEGIN CERTIFICATE-----\nMIIB\n")]
    [InlineData("mismatched END label", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n")]
    [InlineData("invalid base64", "-----BEGIN CERTIFICATE-----\nAAA*\n-----END CERTIFICATE-----\n")]
    [InlineData("invalid base64 under another label", "-----BEGIN PRIVATE KEY-----\nAAAAA\n-----END PRIVATE KEY-----\n")]
    [InlineData("dashes at the end of the text", "text -----")]
    public void ImportFromPem_RefusesMalformedPem_AndAddsNothing(string name, string malformed)
    {
        using Pki pki = Pki.Create("pem-malformed");
        var collection = new X509Certificate2Collection();

        // Stricter than net8, which skips a malformed block: the whole import fails, also for certificates before it.
        var ex = Assert.Throws<CryptographicException>(() => collection.ImportFromPem(Pem("CERTIFICATE", pki.Leaf.RawData) + malformed));
        Assert.IsAssignableFrom<IOException>(ex.InnerException);
        Assert.True(collection.Count == 0, name);
    }

    [Fact]
    public void RelaxedBase64Decoding_SkipsWhitespaceAsOnNet8()
    {
        var options = new JsonSerializerOptions { Converters = { new Base64UrlConverter() } };
        bool previous = Base64UrlConverter.EnableRelaxedDecoding;
        Base64UrlConverter.EnableRelaxedDecoding = true;

        try
        {
            byte[] expected = Convert.FromBase64String("ab+/cQ==");
            Assert.Equal(expected, JsonSerializer.Deserialize<byte[]>("\"ab+/ cQ==\"", options));
            Assert.Equal(expected, JsonSerializer.Deserialize<byte[]>("\"ab+/\\r\\ncQ==\"", options));
        }
        finally
        {
            Base64UrlConverter.EnableRelaxedDecoding = previous;
        }
    }

    // ---- Polyfill semantics (netframework-port.md, section 6) ----

    [Fact]
    public void CrlRevocation_MatchesSerialNumbersWithTheTopBitSet()
    {
        using Pki pki = Pki.Create("serials");
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=serial", key, HashAlgorithmName.SHA256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 topBit = request.Create(pki.Intermediate, now.AddHours(-1), now.AddDays(1), [0x80, 0x01]);
        using X509Certificate2 swapped = request.Create(pki.Intermediate, now.AddHours(-1), now.AddDays(1), [0x01, 0x80]);
        Assert.Equal("008001", topBit.SerialNumber); // DER carries a sign-padding octet

        var builder = new CertificateRevocationListBuilder();
        builder.AddEntry(topBit);
        var crl = CertificateRevocationList.Decode(builder.Build(pki.Intermediate, BigInteger.One, now.AddDays(1), HashAlgorithmName.SHA256));

        Assert.True(crl.IsRevoked(topBit));
        Assert.False(crl.IsRevoked(swapped));
    }

    [Fact]
    public void HexConversions_BehaveAsOnNet8()
    {
        Assert.Equal("00ABFF", Convert.ToHexString(new byte[] { 0x00, 0xAB, 0xFF }));
        Assert.Equal(new byte[] { 0x00, 0xAB, 0xFF }, Convert.FromHexString("00abFF"));
        Assert.Empty(Convert.FromHexString(""));
        Assert.Throws<FormatException>(() => Convert.FromHexString("0"));
        Assert.Throws<FormatException>(() => Convert.FromHexString("0g"));
        Assert.Throws<FormatException>(() => Convert.FromHexString(" 0A"));
    }

    [Fact]
    public void BigEndianGuid_ReadsTheFirstThreeFieldsBigEndian()
    {
        byte[] bytes = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];

        Assert.Equal(new Guid("00010203-0405-0607-0809-0a0b0c0d0e0f"), GuidPolyfills.CreateBigEndian(bytes));
        Assert.Throws<ArgumentException>(() => GuidPolyfills.CreateBigEndian(new byte[15]));
        Assert.Throws<ArgumentException>(() => GuidPolyfills.CreateBigEndian(new byte[17]));
    }

    [Fact]
    public void EnumerateLines_SplitsAsOnNet8()
    {
        static string[] Lines(string text)
        {
            var lines = new List<string>();
            foreach (ReadOnlySpan<char> line in text.AsSpan().EnumerateLines())
                lines.Add(line.ToString());
            return [.. lines];
        }

        Assert.Equal([""], Lines(""));
        Assert.Equal(["a"], Lines("a"));
        Assert.Equal(["a", "b"], Lines("a\r\nb"));
        Assert.Equal(["a", "", "b"], Lines("a\n\nb"));
        Assert.Equal(["a", ""], Lines("a\r\n"));
        Assert.Equal(["a", "", ""], Lines("a\n\r"));
        Assert.Equal(["a", "b", "c", "d", "e", "f", "g"], Lines("a\rb\fc" + (char)0x0085 + "d" + (char)0x2028 + "e" + (char)0x2029 + "f\ng"));
    }

    // ---- Test-only stand-ins (Net472/Pki.cs) ----

    [Fact]
    public void PkiFixtureBuilders_ReproduceNet8Bytes()
    {
        // The inputs that produced TestFiles/netframework/pki-builders-net8.tsv on net8.0 (RFC 6979 A.2.5 P-256 key).
        var caKeyParameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = Convert.FromHexString("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"),
            Q = new ECPoint
            {
                X = Convert.FromHexString("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
                Y = Convert.FromHexString("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
            },
        };
        var results = new List<(string Name, string Value)>();
        var notBefore = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using ECDsa caKey = ECDsa.Create(caKeyParameters);

        var caRequest = new CertificateRequest("CN=Parity CA, O=Fido2 Tests", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using X509Certificate2 caPublic = caRequest.Create(new X500DistinguishedName("CN=Parity Root"), X509SignatureGenerator.CreateForECDsa(caKey), notBefore, notBefore.AddYears(10), [0x80, 0x00, 0x01]);
        using X509Certificate2 ca = caPublic.CopyWithPrivateKey(caKey);

        var noSkiRequest = new CertificateRequest("CN=Parity CA without SKI", caKey, HashAlgorithmName.SHA256);
        noSkiRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 noSkiPublic = noSkiRequest.Create(new X500DistinguishedName("CN=Parity Root"), X509SignatureGenerator.CreateForECDsa(caKey), notBefore, notBefore.AddYears(40), [0x01, 0x02]);
        using X509Certificate2 noSki = noSkiPublic.CopyWithPrivateKey(caKey);

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 leaf = new CertificateRequest("CN=Parity Leaf", leafKey, HashAlgorithmName.SHA256)
            .Create(ca, notBefore, notBefore.AddYears(5), [0x80, 0x01, 0x02]);

        results.Add(("aki-keyid", Convert.ToHexString(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false).RawData)));
        results.Add(("aki-issuer-serial", Convert.ToHexString(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, false, true).RawData)));
        results.Add(("aki-both", Convert.ToHexString(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, true).RawData)));
        results.Add(("aia", Convert.ToHexString(new X509AuthorityInformationAccessExtension(["http://ocsp.example/"], ["http://ca.example/ca.cer"], false).RawData)));
        results.Add(("aia-ca-issuers-only", Convert.ToHexString(new X509AuthorityInformationAccessExtension(null, ["http://ca.example/a.cer", "http://ca.example/b.cer"], false).RawData)));
        results.Add(("cdp", Convert.ToHexString(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(["http://crl.example/ca.crl"], false).RawData)));

        var withEntry = new CertificateRevocationListBuilder();
        withEntry.AddEntry(leaf, new DateTimeOffset(2026, 6, 1, 12, 30, 45, TimeSpan.Zero));
        AddCrl("crl-ski", withEntry.Build(ca, 7, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), HashAlgorithmName.SHA256, thisUpdate: new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero)), HashAlgorithmName.SHA256);

        var empty = new CertificateRevocationListBuilder();
        AddCrl("crl-no-ski", empty.Build(noSki, BigInteger.Parse("123456789012345678901234567890"), new DateTimeOffset(2051, 3, 4, 5, 6, 7, TimeSpan.Zero), HashAlgorithmName.SHA384, thisUpdate: new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero)), HashAlgorithmName.SHA384);

        var expected = ReadVectors("pki-builders-net8.tsv").ToDictionary(static v => v[0], static v => v[1]);
        Assert.Equal(expected.Count, results.Count);
        Assert.All(results, r => Assert.Equal(expected[r.Name], r.Value));

        // DER ECDSA signatures are random, so they are checked by round trip through the library's converter instead.
        byte[] data = Encoding.UTF8.GetBytes("netframework-port");
        byte[] der = caKey.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        Assert.True(caKey.VerifyData(data, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        Assert.True(EcdsaDerSignature.TryConvertToIeeeP1363(caKey, der, out byte[] ieeeP1363));
        Assert.Equal(der, DsaSignatureFormatShims.ToDer(ieeeP1363));

        void AddCrl(string name, byte[] crl, HashAlgorithmName hashAlgorithm)
        {
            AsnReader sequence = new AsnReader(crl, AsnEncodingRules.DER).ReadSequence();
            byte[] tbs = sequence.ReadEncodedValue().ToArray();
            byte[] algorithm = sequence.ReadEncodedValue().ToArray();
            byte[] signature = sequence.ReadBitString(out _);
            results.Add((name + "-tbs", Convert.ToHexString(tbs)));
            results.Add((name + "-alg", Convert.ToHexString(algorithm)));
            results.Add((name + "-sig-valid", caKey.VerifyData(tbs, signature, hashAlgorithm, DSASignatureFormat.Rfc3279DerSequence) ? "true" : "false"));
        }
    }

    // ---- Helpers ----

    private static LegacyX509Chain StrictChain(X509Certificate2 anchor)
    {
        var chain = new LegacyX509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(anchor);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        return chain;
    }

    private static IEnumerable<string[]> ReadVectors(string fileName) =>
        File.ReadLines(Path.Combine("netframework", fileName))
            .Where(static line => line.Length > 0 && line[0] != '#')
            .Skip(1) // column header
            .Select(static line => line.Split('\t'));

    private static string Pem(string label, byte[] data) =>
        $"-----BEGIN {label}-----\n{Convert.ToBase64String(data, Base64FormattingOptions.InsertLineBreaks)}\n-----END {label}-----\n";

    private sealed class Pki : IDisposable
    {
        private Pki(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf, X509Certificate2 expiredLeaf, X509Certificate2 selfSignedLeaf)
        {
            Root = root;
            Intermediate = intermediate;
            Leaf = leaf;
            ExpiredLeaf = expiredLeaf;
            SelfSignedLeaf = selfSignedLeaf;
        }

        public X509Certificate2 Root { get; }

        public X509Certificate2 Intermediate { get; }

        public X509Certificate2 Leaf { get; }

        public X509Certificate2 ExpiredLeaf { get; }

        public X509Certificate2 SelfSignedLeaf { get; }

        public static Pki Create(string name)
        {
            using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            DateTimeOffset now = DateTimeOffset.UtcNow;

            var rootRequest = CaRequest($"CN={name} Root", rootKey);
            X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-30), now.AddYears(5));

            var intermediateRequest = CaRequest($"CN={name} Intermediate", intermediateKey);
            X509Certificate2 intermediate;

            using (X509Certificate2 issued = intermediateRequest.Create(root, now.AddDays(-20), now.AddYears(4), [1, 2, 3, 1]))
            {
                intermediate = issued.CopyWithPrivateKey(intermediateKey);
            }

            var leafRequest = new CertificateRequest($"CN={name} Leaf", leafKey, HashAlgorithmName.SHA256);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            X509Certificate2 leaf = leafRequest.Create(intermediate, now.AddHours(-1), now.AddYears(1), [1, 2, 3, 2]);
            X509Certificate2 expiredLeaf = leafRequest.Create(intermediate, now.AddDays(-10), now.AddDays(-5), [1, 2, 3, 3]);
            X509Certificate2 selfSignedLeaf = leafRequest.CreateSelfSigned(now.AddHours(-1), now.AddYears(1));

            return new Pki(root, intermediate, leaf, expiredLeaf, selfSignedLeaf);
        }

        public void Dispose()
        {
            Root.Dispose();
            Intermediate.Dispose();
            Leaf.Dispose();
            ExpiredLeaf.Dispose();
            SelfSignedLeaf.Dispose();
        }

        private static CertificateRequest CaRequest(string subject, ECDsa key)
        {
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request;
        }
    }
}
#endif
