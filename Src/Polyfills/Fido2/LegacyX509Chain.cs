// Old-target only (net472); see Documentation/netframework-port.md, D4.
#if !NET
#nullable enable
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Win32.SafeHandles;

namespace Fido2NetLib;

/// <summary>
/// .NET Framework stand-in for <see cref="X509Chain"/> with the policy members that .NET 5+ added
/// (<c>TrustMode</c>, <c>CustomTrustStore</c>, <c>DisableCertificateDownloads</c>), so that the chain-building sites
/// differ from the net8.0/net10.0 code only in the type they create.
/// </summary>
/// <remarks>
/// <para>
/// On .NET Framework the managed X509Chain cannot be stopped from downloading an issuer named in a certificate's
/// Authority Information Access extension, and it has no exclusive trust store; with
/// <see cref="X509VerificationFlags.AllowUnknownCertificateAuthority"/> it also hides partial chains. This class
/// therefore builds the chain the way .NET does on Windows: through crypt32, with an exclusive-root chain engine for
/// custom root trust and with AIA retrieval, root auto-update and URL retrieval all disabled.
/// </para>
/// <para>
/// Only the policies this library uses are supported: revocation must be <see cref="X509RevocationMode.NoCheck"/>
/// (the library checks revocation itself), downloads must be disabled, and the only verification flag allowed is
/// <see cref="X509VerificationFlags.AllowUnknownCertificateAuthority"/>. Anything else throws rather than behaving
/// differently from net8.0. Two checks are added on top of the platform's verdict: the raw chain error status must
/// contain nothing that the requested flags do not tolerate, and with custom root trust the chain must end at one of
/// the configured anchors (compared by <see cref="X509Certificate.GetRawCertData"/>).
/// </para>
/// </remarks>
internal sealed class LegacyX509Chain : IDisposable
{
    private X509Chain _chain = new();
    private X509ChainStatus[] _chainStatus = [];

    public LegacyX509ChainPolicy ChainPolicy { get; } = new();

    public X509ChainElementCollection ChainElements => _chain.ChainElements;

    /// <summary>The chain status, with the trailing line break that .NET Framework adds to each text removed.</summary>
    public X509ChainStatus[] ChainStatus => (X509ChainStatus[])_chainStatus.Clone();

    /// <summary>Lets the built chain flow into code that takes an <see cref="X509Chain"/>.</summary>
    public static implicit operator X509Chain(LegacyX509Chain chain) => chain._chain;

    public bool Build(X509Certificate2 certificate)
    {
        if (certificate is null)
            throw new ArgumentNullException(nameof(certificate));

        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            throw new PlatformNotSupportedException("Certificate chain validation on .NET Framework requires Windows.");

        LegacyX509ChainPolicy policy = ChainPolicy;

        if (policy.RevocationMode != X509RevocationMode.NoCheck)
            throw new NotSupportedException("Only X509RevocationMode.NoCheck is supported on this target; revocation is checked by the library.");

        if (!policy.DisableCertificateDownloads)
            throw new NotSupportedException("Certificate downloads are never performed on this target; DisableCertificateDownloads must be set.");

        if ((policy.VerificationFlags & ~X509VerificationFlags.AllowUnknownCertificateAuthority) != 0)
            throw new NotSupportedException($"The verification flags {policy.VerificationFlags} are not supported on this target.");

        bool customRootTrust = policy.TrustMode switch
        {
            X509ChainTrustMode.System => false,
            X509ChainTrustMode.CustomRootTrust => true,
            _ => throw new NotSupportedException($"The trust mode {policy.TrustMode} is not supported on this target."),
        };

        bool allowUnknownCertificateAuthority = (policy.VerificationFlags & X509VerificationFlags.AllowUnknownCertificateAuthority) != 0;

        X509Chain built;
        bool policyAccepted;
        uint errorStatus;

        // Declared in this order so that the chain context is freed first and the exclusive root store last.
        using (SafeCertStoreHandle rootStore = customRootTrust ? CreateMemoryStore(policy.CustomTrustStore) : SafeCertStoreHandle.InvalidHandle)
        using (SafeChainEngineHandle engine = customRootTrust ? CreateExclusiveRootEngine(rootStore) : SafeChainEngineHandle.InvalidHandle)
        using (SafeCertStoreHandle extraStore = CreateMemoryStore(policy.ExtraStore))
        {
            var chainParameters = new Interop.CERT_CHAIN_PARA { cbSize = Marshal.SizeOf<Interop.CERT_CHAIN_PARA>() };
            long verificationTime = policy.VerificationTime.ToFileTime();
            const uint flags = Interop.CERT_CHAIN_DISABLE_AIA | Interop.CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE | Interop.CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;

            SafeChainContextHandle context;
            bool chainCreated = customRootTrust
                ? Interop.CertGetCertificateChain(engine, certificate.Handle, ref verificationTime, extraStore, ref chainParameters, flags, IntPtr.Zero, out context)
                : Interop.CertGetCertificateChain(Interop.HCCE_CURRENT_USER, certificate.Handle, ref verificationTime, extraStore, ref chainParameters, flags, IntPtr.Zero, out context);
            GC.KeepAlive(certificate);

            using (context)
            {
                if (!chainCreated)
                    throw new CryptographicException(Marshal.GetLastWin32Error());

                // CERT_CHAIN_CONTEXT: DWORD cbSize, then CERT_TRUST_STATUS { DWORD dwErrorStatus; DWORD dwInfoStatus; }.
                errorStatus = unchecked((uint)Marshal.ReadInt32(context.DangerousGetHandle(), 4));

                var policyParameters = new Interop.CERT_CHAIN_POLICY_PARA
                {
                    cbSize = Marshal.SizeOf<Interop.CERT_CHAIN_POLICY_PARA>(),
                    dwFlags = (uint)policy.VerificationFlags,
                };
                var policyStatus = new Interop.CERT_CHAIN_POLICY_STATUS { cbSize = Marshal.SizeOf<Interop.CERT_CHAIN_POLICY_STATUS>() };

                if (!Interop.CertVerifyCertificateChainPolicy(Interop.CERT_CHAIN_POLICY_BASE, context, ref policyParameters, ref policyStatus))
                    throw new CryptographicException(Marshal.GetLastWin32Error());

                policyAccepted = policyStatus.dwError == 0;

                // The X509Chain constructor duplicates the context.
                built = new X509Chain(context.DangerousGetHandle());
            }
        }

        _chain.Dispose();
        _chain = built;
        _chainStatus = NormalizeStatus(built.ChainStatus);

        uint toleratedErrors = allowUnknownCertificateAuthority
            ? Interop.CERT_TRUST_IS_UNTRUSTED_ROOT | Interop.CERT_TRUST_IS_PARTIAL_CHAIN
            : 0;

        bool rawStatusAccepted = (errorStatus & ~toleratedErrors) == 0;

        // With custom root trust and no tolerance for unknown authorities the chain must end at a configured anchor.
        bool anchorAccepted = !customRootTrust || allowUnknownCertificateAuthority || EndsAtAnchor(built, policy.CustomTrustStore);

        return policyAccepted && rawStatusAccepted && anchorAccepted;
    }

    public void Dispose() => _chain.Dispose();

    private static bool EndsAtAnchor(X509Chain chain, X509Certificate2Collection anchors)
    {
        int count = chain.ChainElements.Count;

        if (count == 0)
            return false;

        byte[] last = chain.ChainElements[count - 1].Certificate.RawData;

        foreach (X509Certificate2 anchor in anchors)
        {
            if (anchor.RawData.AsSpan().SequenceEqual(last))
                return true;
        }

        return false;
    }

    private static X509ChainStatus[] NormalizeStatus(X509ChainStatus[] status)
    {
        var normalized = new X509ChainStatus[status.Length];

        for (int i = 0; i < status.Length; i++)
        {
            normalized[i] = status[i];
            normalized[i].StatusInformation = status[i].StatusInformation?.TrimEnd('\r', '\n');
        }

        return normalized;
    }

    private static SafeCertStoreHandle CreateMemoryStore(X509Certificate2Collection certificates)
    {
        // A real store is created even when the collection is empty: an engine without an exclusive root store would
        // trust the Windows root store instead.
        SafeCertStoreHandle store = Interop.CertOpenStore(
            Interop.CERT_STORE_PROV_MEMORY,
            Interop.X509_ASN_ENCODING | Interop.PKCS_7_ASN_ENCODING,
            IntPtr.Zero,
            Interop.CERT_STORE_CREATE_NEW_FLAG,
            IntPtr.Zero);

        if (store.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            store.Dispose();
            throw new CryptographicException(error);
        }

        try
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                if (!Interop.CertAddCertificateContextToStore(store, certificate.Handle, Interop.CERT_STORE_ADD_ALWAYS, IntPtr.Zero))
                    throw new CryptographicException(Marshal.GetLastWin32Error());

                GC.KeepAlive(certificate);
            }

            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    private static SafeChainEngineHandle CreateExclusiveRootEngine(SafeCertStoreHandle rootStore)
    {
        // The same fields .NET sets on Windows: only cbSize and hExclusiveRoot, with the Windows 7 layout of the
        // structure (no dwExclusiveFlags, so CERT_CHAIN_EXCLUSIVE_ENABLE_CA_FLAG is never in effect).
        bool addedReference = false;

        try
        {
            rootStore.DangerousAddRef(ref addedReference);

            var configuration = new Interop.CERT_CHAIN_ENGINE_CONFIG
            {
                cbSize = Marshal.SizeOf<Interop.CERT_CHAIN_ENGINE_CONFIG>(),
                hExclusiveRoot = rootStore.DangerousGetHandle(),
            };

            if (!Interop.CertCreateCertificateChainEngine(ref configuration, out SafeChainEngineHandle engine))
            {
                int error = Marshal.GetLastWin32Error();
                engine.Dispose();
                throw new CryptographicException(error);
            }

            return engine;
        }
        finally
        {
            if (addedReference)
                rootStore.DangerousRelease();
        }
    }

    private sealed class SafeCertStoreHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeCertStoreHandle()
            : base(ownsHandle: true)
        {
        }

        public static SafeCertStoreHandle InvalidHandle => new();

        protected override bool ReleaseHandle() => Interop.CertCloseStore(handle, 0);
    }

    private sealed class SafeChainEngineHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeChainEngineHandle()
            : base(ownsHandle: true)
        {
        }

        public static SafeChainEngineHandle InvalidHandle => new();

        protected override bool ReleaseHandle()
        {
            Interop.CertFreeCertificateChainEngine(handle);
            return true;
        }
    }

    private sealed class SafeChainContextHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeChainContextHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle()
        {
            Interop.CertFreeCertificateChain(handle);
            return true;
        }
    }

    // Declarations and structure layouts follow dotnet/runtime (Interop.Crypt32, MIT License, .NET Foundation).
    private static class Interop
    {
        public const uint X509_ASN_ENCODING = 0x00000001;
        public const uint PKCS_7_ASN_ENCODING = 0x00010000;
        public const uint CERT_STORE_CREATE_NEW_FLAG = 0x00002000;
        public const uint CERT_STORE_ADD_ALWAYS = 4;

        public const uint CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL = 0x00000004;
        public const uint CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE = 0x00000100;
        public const uint CERT_CHAIN_DISABLE_AIA = 0x00002000;

        public const uint CERT_TRUST_IS_UNTRUSTED_ROOT = 0x00000020;
        public const uint CERT_TRUST_IS_PARTIAL_CHAIN = 0x00010000;

        public static readonly IntPtr CERT_STORE_PROV_MEMORY = (IntPtr)2;
        public static readonly IntPtr CERT_CHAIN_POLICY_BASE = (IntPtr)1;
        public static readonly IntPtr HCCE_CURRENT_USER = IntPtr.Zero;

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_CHAIN_ENGINE_CONFIG
        {
            public int cbSize;
            public IntPtr hRestrictedRoot;
            public IntPtr hRestrictedTrust;
            public IntPtr hRestrictedOther;
            public int cAdditionalStore;
            public IntPtr rghAdditionalStore;
            public uint dwFlags;
            public int dwUrlRetrievalTimeout;
            public int MaximumCachedCertificates;
            public int CycleDetectionModulus;
            public IntPtr hExclusiveRoot;
            public IntPtr hExclusiveTrustedPeople;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_ENHKEY_USAGE
        {
            public int cUsageIdentifier;
            public IntPtr rgpszUsageIdentifier;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_USAGE_MATCH
        {
            public uint dwType;
            public CERT_ENHKEY_USAGE Usage;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_CHAIN_PARA
        {
            public int cbSize;
            public CERT_USAGE_MATCH RequestedUsage;
            public CERT_USAGE_MATCH RequestedIssuancePolicy;
            public int dwUrlRetrievalTimeout;
            public int fCheckRevocationFreshnessTime;
            public int dwRevocationFreshnessTime;
            public IntPtr pftCacheResync;
            public IntPtr pStrongSignPara;
            public uint dwStrongSignFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_CHAIN_POLICY_PARA
        {
            public int cbSize;
            public uint dwFlags;
            public IntPtr pvExtraPolicyPara;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_CHAIN_POLICY_STATUS
        {
            public int cbSize;
            public uint dwError;
            public int lChainIndex;
            public int lElementIndex;
            public IntPtr pvExtraPolicyStatus;
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern SafeCertStoreHandle CertOpenStore(IntPtr lpszStoreProvider, uint dwEncodingType, IntPtr hCryptProv, uint dwFlags, IntPtr pvPara);

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertAddCertificateContextToStore(SafeCertStoreHandle hCertStore, IntPtr pCertContext, uint dwAddDisposition, IntPtr ppStoreContext);

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertCreateCertificateChainEngine(ref CERT_CHAIN_ENGINE_CONFIG pConfig, out SafeChainEngineHandle phChainEngine);

        [DllImport("crypt32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern void CertFreeCertificateChainEngine(IntPtr hChainEngine);

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertGetCertificateChain(SafeChainEngineHandle hChainEngine, IntPtr pCertContext, ref long pTime, SafeCertStoreHandle hAdditionalStore,
            ref CERT_CHAIN_PARA pChainPara, uint dwFlags, IntPtr pvReserved, out SafeChainContextHandle ppChainContext);

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertGetCertificateChain(IntPtr hChainEngine, IntPtr pCertContext, ref long pTime, SafeCertStoreHandle hAdditionalStore,
            ref CERT_CHAIN_PARA pChainPara, uint dwFlags, IntPtr pvReserved, out SafeChainContextHandle ppChainContext);

        [DllImport("crypt32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern void CertFreeCertificateChain(IntPtr pChainContext);

        [DllImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertVerifyCertificateChainPolicy(IntPtr pszPolicyOID, SafeChainContextHandle pChainContext,
            ref CERT_CHAIN_POLICY_PARA pPolicyPara, ref CERT_CHAIN_POLICY_STATUS pPolicyStatus);
    }
}

/// <summary>
/// The subset of <see cref="X509ChainPolicy"/> that <see cref="LegacyX509Chain"/> supports, with the same defaults.
/// </summary>
internal sealed class LegacyX509ChainPolicy
{
    public X509ChainTrustMode TrustMode { get; set; } = X509ChainTrustMode.System;

    public X509Certificate2Collection CustomTrustStore { get; } = new();

    public X509Certificate2Collection ExtraStore { get; } = new();

    public X509RevocationMode RevocationMode { get; set; } = X509RevocationMode.Online;

    public X509VerificationFlags VerificationFlags { get; set; } = X509VerificationFlags.NoFlag;

    public DateTime VerificationTime { get; set; } = DateTime.Now;

    public bool DisableCertificateDownloads { get; set; }
}
#endif
