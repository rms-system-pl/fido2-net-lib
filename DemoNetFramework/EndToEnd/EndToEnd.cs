#:package System.Formats.Cbor@9.0.24
#:property TargetFramework=net10.0
#:property Nullable=disable
#:property ImplicitUsings=enable
// End-to-end check of the ASP.NET MVC 5 demo, run against a live site (IIS Express from Visual Studio, by default):
//
//     dotnet run EndToEnd.cs [base URL]          (default http://localhost:5280; needs the .NET 10 SDK)
//
// It plays the browser and a software authenticator (one P-256 key, attestation "none"): it registers a passkey and
// signs in over HTTP, exactly as Scripts/webauthn.js does, then tries what an attacker would. The base URL must be one
// of the fido2:Origins in Web.config. Each run uses new usernames, so it can be repeated against the same site.
// Exit code 0 when every check passes.
using System.Formats.Cbor;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

Console.OutputEncoding = Encoding.UTF8;

string origin = (args.Length > 0 ? args[0] : "http://localhost:5280").TrimEnd('/');
const string ForeignOrigin = "https://evil.example";
const string DisplayName = "Zażółć Gęślą Jaźń";

string run = Guid.NewGuid().ToString("N").Substring(0, 8);
string aliceName = "alice-" + run;
string bobName = "bob-" + run;
int failures = 0;

Console.WriteLine("Testing " + origin);

using HttpClient browser = NewClient();
using HttpClient otherBrowser = NewClient();

// The home page carries the ceremony URLs for webauthn.js.
HttpResponseMessage home = await browser.GetAsync("/");
string homeHtml = await home.Content.ReadAsStringAsync();
Check(home.StatusCode == HttpStatusCode.OK && homeHtml.Contains("data-options-url=\"/Passkeys/RegistrationOptions\""), "home page renders with the ceremony URLs");

// Registration.
(JsonNode registered, SoftwareAuthenticator alice) = await RegisterAsync(browser, aliceName, DisplayName, origin);
Check(Status(registered) == "ok" && registered["userName"]?.GetValue<string>() == aliceName, "registration: " + registered.ToJsonString());

// Sign-in, with a DER-encoded ECDSA signature as browsers send it.
JsonNode signInOptions = await SignInOptionsAsync(browser, aliceName);
Check(signInOptions["allowCredentials"]?.AsArray().Count == 1, "sign-in options list the user's one passkey");
JsonNode assertion = alice.CreateAssertion(signInOptions, origin);
JsonNode signedIn = await PostJsonAsync(browser, "/Passkeys/SignIn", assertion);
Check(Status(signedIn) == "ok" && signedIn["redirectUrl"]?.GetValue<string>() == "/Home/Dashboard", "sign-in: " + signedIn.ToJsonString());

// The dashboard, with the display name intact. MVC 5 writes U+00A0 to U+00FF as numeric character references, so the
// text is compared after HTML decoding, as a browser shows it.
HttpResponseMessage dashboard = await browser.GetAsync("/Home/Dashboard");
string dashboardHtml = await dashboard.Content.ReadAsStringAsync();
char[] mojibake = [(char)0xFFFD, (char)0x00C3, (char)0x00C4, (char)0x00C5];
Check(dashboard.StatusCode == HttpStatusCode.OK, "dashboard is shown after sign-in");
Check(WebUtility.HtmlDecode(dashboardHtml).Contains("Signed in as " + DisplayName), "dashboard shows the Polish display name: " + DisplayName);
Check(dashboardHtml.IndexOfAny(mojibake) < 0, "no mojibake in the dashboard (U+FFFD, or the U+00C3/C4/C5 lead characters of mis-decoded UTF-8)");
Check(dashboard.Content.Headers.ContentType?.CharSet?.Equals("utf-8", StringComparison.OrdinalIgnoreCase) == true, "dashboard is served as UTF-8");
Check(dashboardHtml.Contains(Base64Url(alice.CredentialId)), "dashboard lists the passkey");

// The same assertion again: its challenge was used up.
JsonNode replay = await PostJsonAsync(browser, "/Passkeys/SignIn", assertion);
Check(Status(replay) == "error", "replayed assertion is refused: " + ErrorMessage(replay));

// A signature with one bit flipped.
JsonNode tampered = await PostJsonAsync(browser, "/Passkeys/SignIn",
    alice.CreateAssertion(await SignInOptionsAsync(browser, aliceName), origin, signature => { signature[^1] ^= 1; return signature; }));
Check(Status(tampered) == "error", "tampered signature is refused: " + ErrorMessage(tampered));

// An assertion made on another site.
JsonNode foreign = await PostJsonAsync(browser, "/Passkeys/SignIn", alice.CreateAssertion(await SignInOptionsAsync(browser, aliceName), ForeignOrigin));
Check(Status(foreign) == "error", "assertion from another origin is refused: " + ErrorMessage(foreign));

// 200,000 nested indefinite-length SEQUENCEs as the signature. A recursive ASN.1 parser would overflow the stack and
// take the worker process down; the site must refuse it and keep answering.
byte[] nested = new byte[400_000];
for (int i = 0; i < nested.Length; i += 2)
{
    nested[i] = 0x30;
    nested[i + 1] = 0x80;
}

JsonNode deep = await PostJsonAsync(browser, "/Passkeys/SignIn", alice.CreateAssertion(await SignInOptionsAsync(browser, aliceName), origin, _ => nested));
Check(Status(deep) == "error", "deeply nested DER signature is refused: " + ErrorMessage(deep));
Check((await browser.GetAsync("/")).StatusCode == HttpStatusCode.OK, "the site still answers afterwards");

// Another user's passkey offered while signing in as alice.
(JsonNode bobRegistered, SoftwareAuthenticator bob) = await RegisterAsync(otherBrowser, bobName, "Bob", origin);
Check(Status(bobRegistered) == "ok", "registration of a second user");
JsonNode crossUser = await PostJsonAsync(browser, "/Passkeys/SignIn", bob.CreateAssertion(await SignInOptionsAsync(browser, aliceName), origin));
Check(Status(crossUser) == "error", "another user's passkey is refused: " + ErrorMessage(crossUser));

// A registration made on another site.
(JsonNode foreignRegistration, SoftwareAuthenticator _) = await RegisterAsync(otherBrowser, "mallory-" + run, "Mallory", ForeignOrigin);
Check(Status(foreignRegistration) == "error", "registration from another origin is refused: " + ErrorMessage(foreignRegistration));

// An unknown user, and signing out.
JsonNode unknown = await SignInOptionsAsync(otherBrowser, "nobody-" + run);
Check(Status(unknown) == "error", "unknown user gets an error: " + ErrorMessage(unknown));
HttpResponseMessage signOut = await browser.PostAsync("/Passkeys/SignOut", new FormUrlEncodedContent([]));
HttpResponseMessage afterSignOut = await browser.GetAsync("/Home/Dashboard");
Check(signOut.StatusCode == HttpStatusCode.Redirect && afterSignOut.StatusCode == HttpStatusCode.Redirect, "after sign-out the dashboard redirects to the home page");

Console.WriteLine(failures == 0 ? "ALL PASSED" : failures + " FAILED");
return failures == 0 ? 0 : 1;

void Check(bool condition, string description)
{
    Console.WriteLine((condition ? "PASS  " : "FAIL  ") + description);

    if (!condition)
    {
        failures++;
    }
}

HttpClient NewClient()
{
    HttpClientHandler handler = new HttpClientHandler { CookieContainer = new CookieContainer(), AllowAutoRedirect = false };
    return new HttpClient(handler) { BaseAddress = new Uri(origin) };
}

async Task<(JsonNode Result, SoftwareAuthenticator Authenticator)> RegisterAsync(HttpClient client, string userName, string displayName, string clientOrigin)
{
    JsonNode options = await PostFormAsync(client, "/Passkeys/RegistrationOptions", new Dictionary<string, string> { ["userName"] = userName, ["displayName"] = displayName });

    if (Status(options) == "error")
    {
        return (options, null);
    }

    SoftwareAuthenticator authenticator = new SoftwareAuthenticator(FromBase64Url(options["user"]["id"].GetValue<string>()));
    JsonNode response = authenticator.CreateAttestation(options, clientOrigin);
    return (await PostJsonAsync(client, "/Passkeys/Register", response), authenticator);
}

async Task<JsonNode> SignInOptionsAsync(HttpClient client, string userName)
{
    return await PostFormAsync(client, "/Passkeys/SignInOptions", new Dictionary<string, string> { ["userName"] = userName });
}

static async Task<JsonNode> PostFormAsync(HttpClient client, string url, Dictionary<string, string> fields)
{
    HttpResponseMessage response = await client.PostAsync(url, new FormUrlEncodedContent(fields));
    return await ReadJsonAsync(url, response);
}

static async Task<JsonNode> PostJsonAsync(HttpClient client, string url, JsonNode body)
{
    HttpResponseMessage response = await client.PostAsync(url, new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"));
    return await ReadJsonAsync(url, response);
}

static async Task<JsonNode> ReadJsonAsync(string url, HttpResponseMessage response)
{
    string text = await response.Content.ReadAsStringAsync();

    if (!response.IsSuccessStatusCode)
    {
        throw new HttpRequestException(url + ": HTTP " + (int)response.StatusCode + ": " + text.Substring(0, Math.Min(400, text.Length)));
    }

    return JsonNode.Parse(text);
}

static string Status(JsonNode node) => node["status"]?.GetValue<string>();

static string ErrorMessage(JsonNode node) => node["errorMessage"]?.GetValue<string>() ?? string.Empty;

static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static byte[] FromBase64Url(string value)
{
    string base64 = value.Replace('-', '+').Replace('_', '/');
    return Convert.FromBase64String(base64.PadRight(base64.Length + ((4 - (base64.Length % 4)) % 4), '='));
}

/// <summary>
/// A platform authenticator in software: one P-256 key, attestation "none", user present and verified. It produces the
/// JSON that <c>PublicKeyCredential.toJSON()</c> gives in a browser.
/// </summary>
sealed class SoftwareAuthenticator
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly byte[] _userHandle;
    private uint _signatureCounter;

    public SoftwareAuthenticator(byte[] userHandle)
    {
        _userHandle = userHandle;
    }

    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(16);

    /// <summary>The response to navigator.credentials.create() for the given options.</summary>
    public JsonNode CreateAttestation(JsonNode options, string clientOrigin)
    {
        // authenticatorData: rpIdHash, flags UP|UV|AT, counter 0, then the attested credential data
        // (AAGUID of zeros, credential ID length and ID, COSE public key).
        byte[] authenticatorData =
        [
            .. RpIdHash(options["rp"]["id"].GetValue<string>()),
            0x45,
            .. BigEndian(0),
            .. new byte[16],
            0,
            (byte)CredentialId.Length,
            .. CredentialId,
            .. CoseKey()
        ];

        CborWriter attestationObject = new CborWriter(CborConformanceMode.Ctap2Canonical);
        attestationObject.WriteStartMap(3);
        attestationObject.WriteTextString("fmt");
        attestationObject.WriteTextString("none");
        attestationObject.WriteTextString("attStmt");
        attestationObject.WriteStartMap(0);
        attestationObject.WriteEndMap();
        attestationObject.WriteTextString("authData");
        attestationObject.WriteByteString(authenticatorData);
        attestationObject.WriteEndMap();

        byte[] clientData = ClientData("webauthn.create", options["challenge"].GetValue<string>(), clientOrigin);

        return new JsonObject
        {
            ["id"] = Base64Url(CredentialId),
            ["rawId"] = Base64Url(CredentialId),
            ["type"] = "public-key",
            ["authenticatorAttachment"] = "platform",
            ["response"] = new JsonObject
            {
                ["clientDataJSON"] = Base64Url(clientData),
                ["attestationObject"] = Base64Url(attestationObject.Encode()),
                ["transports"] = new JsonArray("internal")
            },
            ["clientExtensionResults"] = new JsonObject { ["credProps"] = new JsonObject { ["rk"] = true } }
        };
    }

    /// <summary>The response to navigator.credentials.get(); <paramref name="tamper"/> may replace the signature.</summary>
    public JsonNode CreateAssertion(JsonNode options, string clientOrigin, Func<byte[], byte[]> tamper = null)
    {
        _signatureCounter++;

        // authenticatorData: rpIdHash, flags UP|UV, counter.
        byte[] authenticatorData = [.. RpIdHash(options["rpId"].GetValue<string>()), 0x05, .. BigEndian(_signatureCounter)];
        byte[] clientData = ClientData("webauthn.get", options["challenge"].GetValue<string>(), clientOrigin);
        byte[] signature = _key.SignData([.. authenticatorData, .. SHA256.HashData(clientData)], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        if (tamper != null)
        {
            signature = tamper(signature);
        }

        return new JsonObject
        {
            ["id"] = Base64Url(CredentialId),
            ["rawId"] = Base64Url(CredentialId),
            ["type"] = "public-key",
            ["response"] = new JsonObject
            {
                ["clientDataJSON"] = Base64Url(clientData),
                ["authenticatorData"] = Base64Url(authenticatorData),
                ["signature"] = Base64Url(signature),
                ["userHandle"] = Base64Url(_userHandle)
            },
            ["clientExtensionResults"] = new JsonObject()
        };
    }

    private byte[] CoseKey()
    {
        ECParameters parameters = _key.ExportParameters(false);
        CborWriter writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);   // kty: EC2
        writer.WriteInt32(2);
        writer.WriteInt32(3);   // alg: ES256
        writer.WriteInt32(-7);
        writer.WriteInt32(-1);  // crv: P-256
        writer.WriteInt32(1);
        writer.WriteInt32(-2);  // x
        writer.WriteByteString(parameters.Q.X);
        writer.WriteInt32(-3);  // y
        writer.WriteByteString(parameters.Q.Y);
        writer.WriteEndMap();
        return writer.Encode();
    }

    private static byte[] RpIdHash(string rpId) => SHA256.HashData(Encoding.UTF8.GetBytes(rpId));

    private static byte[] BigEndian(uint value) => [(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value];

    private static byte[] ClientData(string type, string challenge, string clientOrigin)
    {
        JsonObject clientData = new JsonObject
        {
            ["type"] = type,
            ["challenge"] = challenge,
            ["origin"] = clientOrigin,
            ["crossOrigin"] = false
        };

        return Encoding.UTF8.GetBytes(clientData.ToJsonString());
    }

    private static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
