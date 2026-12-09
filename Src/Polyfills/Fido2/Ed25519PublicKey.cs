// Old-target only (net472); see Documentation/netframework-port.md, D6.
// NSec.Cryptography has only a net8.0 asset, and .NET Framework has no Ed25519, so the old target verifies Ed25519 with
// BouncyCastle.Cryptography. Built without it (DisableNSec=true), EdDSA is refused as on every other target.
#if !NET && !FIDO2_DISABLE_NSEC
#nullable enable
using System;

using BcEd25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace Fido2NetLib;

/// <summary>
/// An Ed25519 public key with the acceptance rules of libsodium (what NSec uses on net8.0/net10.0), never laxer.
/// </summary>
/// <remarks>
/// <para>
/// Plain BouncyCastle verification (Ed25519Signer, or Ed25519.Verify on raw bytes) is laxer than libsodium: it uses the
/// cofactored equation and accepts small-order and mixed-order R values that libsodium rejects. Validating both the
/// public key and R with <c>ValidatePublicKeyFull</c> (canonical, on the curve, not of small order, in the prime-order
/// subgroup) closes that gap: on keys generated honestly this accepts exactly what libsodium accepts.
/// </para>
/// <para>
/// It is stricter in one case: a public key with a small-order (torsion) component never verifies, while libsodium
/// accepts such a key's signatures when the cofactorless equation holds. No honest key generation produces such keys.
/// </para>
/// </remarks>
internal sealed class Ed25519PublicKey
{
    // null when the 32 bytes are not a valid public key: such a key imports, as with NSec, but never verifies.
    private readonly BcEd25519.PublicPoint? _point;

    private Ed25519PublicKey(BcEd25519.PublicPoint? point)
    {
        _point = point;
    }

    /// <summary>Imports a raw 32-byte public key, with NSec's exception for a key of the wrong length.</summary>
    public static Ed25519PublicKey Import(byte[] publicKey)
    {
        if (publicKey is null)
            throw new ArgumentNullException(nameof(publicKey));

        if (publicKey.Length != BcEd25519.PublicKeySize)
            throw new FormatException("The key BLOB is not in the correct format.");

        return new Ed25519PublicKey(BcEd25519.ValidatePublicKeyFullExport(publicKey, 0));
    }

    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (_point is null || signature.Length != BcEd25519.SignatureSize)
            return false;

        byte[] signatureBytes = signature.ToArray();

        // R (the first half of the signature) must be a canonical point of prime order, as libsodium requires.
        if (!BcEd25519.ValidatePublicKeyFull(signatureBytes, 0))
            return false;

        byte[] message = data.ToArray();
        return BcEd25519.Verify(signatureBytes, 0, _point, message, 0, message.Length);
    }
}
#endif
