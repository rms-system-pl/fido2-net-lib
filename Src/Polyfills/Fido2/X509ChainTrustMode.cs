// Old-target only (net472); see Documentation/netframework-port.md, D4.
#if !NET
namespace System.Security.Cryptography.X509Certificates;

/// <summary>
/// Downlevel stand-in for the .NET 5+ enum of the same name, used through <see cref="Fido2NetLib.LegacyX509Chain"/>.
/// </summary>
internal enum X509ChainTrustMode
{
    /// <summary>Trust comes from the platform's root store.</summary>
    System = 0,

    /// <summary>Trust comes only from <see cref="Fido2NetLib.LegacyX509ChainPolicy.CustomTrustStore"/>.</summary>
    CustomRootTrust = 1,
}
#endif
