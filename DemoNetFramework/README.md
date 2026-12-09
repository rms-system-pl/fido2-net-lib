# Passkeys on ASP.NET MVC 5 (.NET Framework 4.8)

A small demo of the FIDO2 .NET library in a classic ASP.NET MVC 5 application: register a passkey for a username,
sign in with it, and see the registered passkeys on a dashboard. It is the "passwordless" scenario of the ASP.NET Core
demo in `../Demo`, rebuilt the way an existing MVC 5 application would host it, and it consumes the `net472` builds of
the library projects under `../Src` (see `../Documentation/netframework-port.md`).

## Running it

Requirements: Visual Studio 2022 17.4 or later (Visual Studio 2026 was used) with the ASP.NET and web development
workload, the .NET Framework 4.8 targeting pack, and the .NET 10 SDK (the library projects also build for net8.0 and
net10.0).

1. Open `DemoNetFramework.sln` and press F5. IIS Express serves the site at `http://localhost:5280/`.
2. Register a passkey with any username. The browser asks for Windows Hello, a phone or a security key.
3. Sign in with the same username. The dashboard lists the user's passkeys.

The browser needs the WebAuthn Level 3 JSON methods (`PublicKeyCredential.parseCreationOptionsFromJSON`): current
Chrome, Edge, Firefox or Safari. `http://localhost` counts as a secure origin; any other host needs https.

The dotnet CLI cannot build classic web projects (they import `Microsoft.WebApplication.targets` from Visual Studio), so
the demo has its own solution and is not part of `fido2-net-lib.sln`. From a command line, use Visual Studio's
MSBuild: `MSBuild.exe DemoNetFramework.sln -restore`.

### Another host or port

`Web.config` holds the relying party: `fido2:RelyingPartyId` is the domain the passkeys are bound to (`localhost`), and
`fido2:Origins` lists every origin the pages are served from, with scheme and port. Change both together; a response
from an origin that is not listed is rejected. The IIS Express port is set in `DemoNetFramework.csproj` (`IISUrl`).

## How it is put together

| File | Role |
|---|---|
| `Services/PasskeyService.cs` | The two ceremonies, each in two steps (options for the browser, then verification), and the dashboard data. All library calls are here. |
| `Services/PasskeySettings.cs` | Builds `Fido2Configuration` from `Web.config`. |
| `App_Start/PasskeyConfig.cs` | Creates the single `PasskeyService` at start-up (MVC 5 has no built-in dependency injection). |
| `Controllers/PasskeysController.cs` | Thin JSON endpoints: `RegistrationOptions`, `Register`, `SignInOptions`, `SignIn`, `SignOut`. Keeps the options in the session between the two steps and removes them before verifying, so a challenge is answered once. |
| `Controllers/HomeController.cs` | The home page and the dashboard. |
| `Infrastructure/JsonText.cs` | JSON in and out with System.Text.Json, which the Fido2 types are annotated for. MVC 5's `Json()` and its JSON model binding use JavaScriptSerializer, which does not understand those annotations (base64url byte arrays, for example). |
| `Scripts/webauthn.js`, `Scripts/index.js` | The browser side, adapted from `../Demo/wwwroot/js/webauthn.js`. The endpoint URLs come from `data-` attributes rendered with `Url.Action`, so the site also works in an IIS virtual directory. |
| `Web.config` | Relying party settings, UTF-8 globalization, binding redirects, and the Roslyn compiler for the views. |

## What is simplified

- Users and passkeys live in `DevelopmentInMemoryStore` and are lost when the application restarts. A real application
  stores them in its own tables (the `StoredCredential` fields show what to keep).
- "Signed in" is a session value. A real application issues its authentication cookie (OWIN cookie authentication or
  FormsAuthentication) after `CompleteSignInAsync` succeeds, and starts a new session.
- No FIDO Metadata Service (`new Fido2(configuration)` without an `IMetadataService`), and attestation `none`: any
  authenticator may register.
- The JSON endpoints have no anti-forgery token. The ceremonies themselves are bound to the origin and to a one-time
  challenge, but a production application should protect the options endpoints too.

## Moving this into an existing MVC 5 application

- **Compiler:** C# 11 or later in the project (`<LangVersion>`), because the library's parameter types have `required`
  and `init` members. Views compiled at run time (Microsoft.CodeDom.Providers.DotNetCompilerPlatform 4.1.0, C# 10)
  should not construct Fido2 types; do that in compiled code, as `PasskeyService` does.
- **Binding redirects:** web projects do not generate them. `Web.config` lists the ones this demo needs; after updating
  a package, compare the versions in `bin` with the references (section 12 of the port documentation has the list).
- **`<httpRuntime targetFramework="4.8" />`** and `async` actions all the way; never block on the library's tasks.
- **`netstandard` in `<compilation><assemblies>`**, because Fido2.Models is a netstandard2.0 assembly.
- **BouncyCastle:** the net472 build of Fido2 depends on BouncyCastle.Cryptography 2.7.0. An application that also uses
  Portable.BouncyCastle or BouncyCastle 1.8.x (assembly `BouncyCastle.Crypto`) gets conflicting types.

## Polish and other non-ASCII text

The pages are UTF-8 end to end (`<globalization>` in `Web.config`, `<meta charset="utf-8">`, source files saved as UTF-8
with a BOM). MVC 5's default HTML encoder writes characters from U+00A0 to U+00FF as numeric references, so the page
source of a display name "Zażółć" contains `Zaż&#243;łć`; browsers show `Zażółć`. In JSON, System.Text.Json escapes
non-ASCII characters (`\u017C` for `ż`), which `JSON.parse` turns back into the same text.

## End-to-end check

`EndToEnd/EndToEnd.cs` checks a running site without a browser. It plays the browser and a software authenticator
(one P-256 key, attestation `none`), registers a passkey and signs in over HTTP the way `Scripts/webauthn.js` does,
then tries what an attacker would. Start the site (F5 in Visual Studio), then, with the .NET 10 SDK:

```
cd EndToEnd
dotnet run EndToEnd.cs
```

Pass another base URL as the argument when the site runs elsewhere; it must be one of the `fido2:Origins`. Each run
uses new usernames, so it can be repeated against the same site, and the exit code is 0 only when all 19 checks pass:

- registration and sign-in (a DER-encoded ECDSA signature, as browsers send it), and the dashboard, with a Polish
  display name intact and the page served as UTF-8;
- refused: a replayed assertion, a tampered signature, an assertion and a registration from another origin, another
  user's passkey, an unknown user, and a signature of 200,000 nested DER SEQUENCEs, after which the site must still
  answer;
- after signing out, the dashboard redirects to the home page.

The script is not part of the web project's build and is not served: IIS refuses requests for `.cs` files.

## What was checked

Built with Visual Studio 2026's MSBuild, views included (`-p:MvcBuildViews=true`): 0 warnings, 0 errors. On IIS
Express, all 19 checks of the end-to-end script passed. A real browser with a real authenticator was not part of that
check.
