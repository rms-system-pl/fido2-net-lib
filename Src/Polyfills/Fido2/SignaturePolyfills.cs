// Old-target polyfill (net472 only); see Documentation/netframework-port.md, D7.
// DSASignatureFormat and the span/format overloads of VerifyData (.NET 5), as extension methods so that the signature
// call sites stay unchanged. Verification itself stays on the platform (ECDsaCng/RSACng on .NET Framework); only the
// encoding of a DER signature is converted, with BouncyCastle, to the IEEE P1363 form that .NET Framework's ECDsa
// expects.
#if !NET
#nullable enable
using System;
using System.Diagnostics.CodeAnalysis;

using Fido2NetLib;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Signers;

using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace System.Security.Cryptography;

/// <summary>Downlevel stand-in for the .NET 5+ enum of the same name (same values).</summary>
internal enum DSASignatureFormat
{
    IeeeP1363FixedFieldConcatenation = 0,
    Rfc3279DerSequence = 1,
}

internal static class SignaturePolyfills
{
    /// <summary>
    /// Same contract as the .NET 5+ <c>ECDsa.VerifyData(data, signature, hashAlgorithm, signatureFormat)</c>: a signature
    /// that is not well-formed in the requested format does not verify.
    /// </summary>
    public static bool VerifyData(this ECDsa key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, DSASignatureFormat signatureFormat)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));

        if (string.IsNullOrEmpty(hashAlgorithm.Name))
            throw new ArgumentException("The hash algorithm name cannot be null or empty.", nameof(hashAlgorithm));

        byte[] ieeeP1363;

        switch (signatureFormat)
        {
            case DSASignatureFormat.IeeeP1363FixedFieldConcatenation:
                ieeeP1363 = signature.ToArray();
                break;

            case DSASignatureFormat.Rfc3279DerSequence:
                if (!EcdsaDerSignature.TryConvertToIeeeP1363(key, signature, out byte[]? converted))
                    return false;

                ieeeP1363 = converted;
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(signatureFormat), signatureFormat, null);
        }

        return key.VerifyData(data.ToArray(), ieeeP1363, hashAlgorithm);
    }

    /// <summary>Same contract as the .NET Core 2.1+ span overload of <c>RSA.VerifyData</c>.</summary>
    public static bool VerifyData(this RSA key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));

        return key.VerifyData(data.ToArray(), signature.ToArray(), hashAlgorithm, padding);
    }
}

/// <summary>
/// Converts an RFC 3279 Ecdsa-Sig-Value (DER) to IEEE P1363 (r || s) with BouncyCastle's DSA encodings. The input must
/// be exactly the canonical DER encoding of a SEQUENCE of two non-negative INTEGERs below the order of the key's curve;
/// anything else does not verify.
/// </summary>
/// <remarks>
/// <para>
/// Stricter than .NET 5+ in one case (D7): .NET accepts an INTEGER whose top bit is set without a 0x00 sign pad (a
/// negative number in DER) when it fits the field; BouncyCastle rejects it. Values at or above the curve order, which
/// .NET leaves to the platform, are rejected here already; the platform rejects them too.
/// </para>
/// <para>
/// BouncyCastle's ASN.1 parser recurses into nested structures. Input longer than the largest valid signature for the
/// curve is refused before parsing, so untrusted data can never nest deeply enough to exhaust the stack.
/// </para>
/// </remarks>
internal static class EcdsaDerSignature
{
    public static bool TryConvertToIeeeP1363(ECDsa key, ReadOnlySpan<byte> derSignature, [NotNullWhen(true)] out byte[]? ieeeP1363)
    {
        ieeeP1363 = null;

        if (key is null)
            throw new ArgumentNullException(nameof(key));

        BcBigInteger? order = GetCurveOrder(key);

        if (order is null || derSignature.IsEmpty || derSignature.Length > StandardDsaEncoding.Instance.GetMaxEncodingSize(order))
            return false;

        try
        {
            BcBigInteger[] rs = StandardDsaEncoding.Instance.Decode(order, derSignature.ToArray());
            ieeeP1363 = PlainDsaEncoding.Instance.Encode(order, rs[0], rs[1]);
            return true;
        }
        catch (Exception)
        {
            // Malformed input surfaces from BouncyCastle as ArgumentException, InvalidCastException or IOException;
            // whatever the type, a signature that cannot be decoded does not verify (.NET 5+ returns false, too).
            ieeeP1363 = null;
            return false;
        }
    }

    /// <summary>The order of the key's named curve, or null for a curve BouncyCastle does not know (fails closed).</summary>
    private static BcBigInteger? GetCurveOrder(ECDsa key)
    {
        ECCurve curve = EcCurvePolyfills.WithOidValue(key.ExportParameters(false).Curve);

        if (!curve.IsNamed || curve.Oid?.Value is not string oid || !DerObjectIdentifier.TryFromID(oid, out DerObjectIdentifier? identifier))
            return null;

        return ECNamedCurveTable.GetByOid(identifier)?.N;
    }
}
#endif
