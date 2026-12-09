using Fido2Demo.NetFramework.Services;

using Fido2NetLib;
using Fido2NetLib.Development;

namespace Fido2Demo.NetFramework
{
    /// <summary>
    /// Creates the application's single <see cref="PasskeyService"/> at start-up. MVC 5 has no built-in dependency
    /// injection, so controllers take it from here; with a container, register it as a singleton instead.
    /// </summary>
    public static class PasskeyConfig
    {
        public static PasskeyService Service { get; private set; }

        public static void Register()
        {
            Fido2Configuration configuration = PasskeySettings.Load();

            // No metadata service: authenticators are not checked against the FIDO Metadata Service. Add one when the
            // application needs to restrict which authenticators may register.
            IFido2 fido2 = new Fido2(configuration);

            Service = new PasskeyService(fido2, new DevelopmentInMemoryStore());
        }
    }
}
