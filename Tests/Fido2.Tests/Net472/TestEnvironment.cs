#if NETFRAMEWORK
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Fido2NetLib.Tests.Net472
{
    /// <summary>
    /// The test helpers create RSA keys with the parameterless <see cref="RSA.Create()"/>, which on .NET Framework is a
    /// 1024-bit RSACryptoServiceProvider that cannot sign PSS. Inside the test process it is mapped to RSACng, the
    /// implementation .NET 5+ uses on Windows.
    /// </summary>
    /// <remarks>
    /// The library never relies on this: it creates RSACng itself. NetFrameworkPortTests checks that by mapping
    /// RSA.Create() back to RSACryptoServiceProvider while it verifies PSS signatures through the library.
    /// </remarks>
    internal static class TestEnvironment
    {
        [ModuleInitializer]
        internal static void Initialize() => UseRsaCngForRsaCreate();

        internal static void UseRsaCngForRsaCreate() =>
            CryptoConfig.AddAlgorithm(typeof(RSACng), "RSA", "System.Security.Cryptography.RSA");

        internal static void UseRsaCryptoServiceProviderForRsaCreate() =>
            CryptoConfig.AddAlgorithm(typeof(RSACryptoServiceProvider), "RSA", "System.Security.Cryptography.RSA");
    }
}
#endif
