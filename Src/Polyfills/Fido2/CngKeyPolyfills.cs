// Old-target only (net472); see Documentation/netframework-port.md, section 7.
#if !NET
#nullable enable
using System;
using System.Security.Cryptography;

namespace Fido2NetLib;

#if NETFRAMEWORK
/// <summary>
/// Creates public keys on CNG explicitly. On .NET Framework, <c>RSA.Create()</c> returns RSACryptoServiceProvider,
/// which cannot verify PSS and imports keys differently, and the parameterless factories depend on CryptoConfig
/// mappings that machine.config can change. RSACng and ECDsaCng are what .NET 5+ uses on Windows.
/// </summary>
internal static class CngKeyPolyfills
{
    public static RSA CreateRsa(RSAParameters parameters)
    {
        var rsa = new RSACng();

        try
        {
            rsa.ImportParameters(parameters);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    public static ECDsa CreateECDsa(ECParameters parameters)
    {
        var ecdsa = new ECDsaCng();

        try
        {
            // Validates that the point lies on the curve, as ECDsa.Create(ECParameters) does.
            ecdsa.ImportParameters(parameters);
            return ecdsa;
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }
}
#endif

/// <summary>
/// .NET Framework exports a named curve with only <c>Oid.FriendlyName</c> set (nistP256, nistP384, nistP521, secP256k1),
/// so code that compares <c>Oid.Value</c> would throw. This restores the OID value for those curves without changing
/// which curves are accepted.
/// </summary>
internal static class EcCurvePolyfills
{
    public static ECCurve WithOidValue(ECCurve curve)
    {
        if (!curve.IsNamed || curve.Oid?.Value is not null)
            return curve;

        return curve.Oid?.FriendlyName switch
        {
            "nistP256" or "ECDSA_P256" => ECCurve.NamedCurves.nistP256,
            "nistP384" or "ECDSA_P384" => ECCurve.NamedCurves.nistP384,
            "nistP521" or "ECDSA_P521" => ECCurve.NamedCurves.nistP521,
            "secP256k1" => ECCurve.CreateFromOid(new Oid("1.3.132.0.10", "secP256k1")),
            _ => curve,
        };
    }
}
#endif
