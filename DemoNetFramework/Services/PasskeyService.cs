using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Threading;
using System.Threading.Tasks;

using Fido2Demo.NetFramework.Models;

using Fido2NetLib;
using Fido2NetLib.Development;
using Fido2NetLib.Objects;
using Fido2NetLib.Serialization;

namespace Fido2Demo.NetFramework.Services
{
    /// <summary>
    /// The two passkey ceremonies, registration and sign-in, each in two steps: options for the browser, then
    /// verification of what the browser sent back. Controllers keep the options between the steps (in the session)
    /// and call these methods; one instance serves the whole application (see <c>PasskeyConfig</c>).
    /// </summary>
    /// <remarks>
    /// <see cref="DevelopmentInMemoryStore"/> stands in for a database: everything is lost when the application
    /// restarts. A real application keeps users and credentials in its own tables.
    /// </remarks>
    public sealed class PasskeyService
    {
        private readonly IFido2 _fido2;
        private readonly DevelopmentInMemoryStore _store;

        public PasskeyService(IFido2 fido2, DevelopmentInMemoryStore store)
        {
            _fido2 = fido2 ?? throw new ArgumentNullException(nameof(fido2));
            _store = store ?? throw new ArgumentNullException(nameof(store));
        }

        /// <summary>Registration, step 1: the options for <c>navigator.credentials.create()</c>, as JSON.</summary>
        public string CreateRegistrationOptions(string userName, string displayName)
        {
            string name = RequireUserName(userName);
            string shownName = string.IsNullOrWhiteSpace(displayName) ? name : displayName.Trim();

            // The user handle is random, not derived from the username: WebAuthn says it must not contain
            // personally identifying information, and authenticators store it next to the passkey.
            Fido2User user = _store.GetOrAddUser(name, () => new Fido2User
            {
                Name = name,
                DisplayName = shownName,
                Id = NewUserHandle()
            });

            // Credentials the user already has, so the same authenticator is not registered twice.
            List<PublicKeyCredentialDescriptor> existingCredentials = _store.GetCredentialsByUser(user)
                .Select(credential => credential.Descriptor)
                .ToList();

            CredentialCreateOptions options = _fido2.RequestNewCredential(new RequestNewCredentialParams
            {
                User = user,
                ExcludeCredentials = existingCredentials,
                AuthenticatorSelection = new AuthenticatorSelection
                {
                    ResidentKey = ResidentKeyRequirement.Preferred,
                    UserVerification = UserVerificationRequirement.Preferred
                },
                AttestationPreference = AttestationConveyancePreference.None,
                Extensions = new AuthenticationExtensionsClientInputs { CredProps = true }
            });

            return options.ToJson();
        }

        /// <summary>
        /// Registration, step 2: verifies the browser's response against the options from step 1 and stores the new
        /// credential. Returns the name of the user it was registered for.
        /// </summary>
        public async Task<string> CompleteRegistrationAsync(string optionsJson, string responseJson, CancellationToken cancellationToken)
        {
            CredentialCreateOptions options = CredentialCreateOptions.FromJson(optionsJson);
            AuthenticatorAttestationRawResponse response = Deserialize(responseJson, FidoModelSerializerContext.Default.AuthenticatorAttestationRawResponse);

            RegisteredPublicKeyCredential credential = await _fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = response,
                OriginalOptions = options,
                IsCredentialIdUniqueToUserCallback = IsCredentialIdUniqueAsync
            }, cancellationToken);

            _store.AddCredentialToUser(options.User, new StoredCredential
            {
                Id = credential.Id,
                RpId = credential.RpId,
                PublicKey = credential.PublicKey,
                UserHandle = credential.User.Id,
                SignCount = credential.SignCount,
                AttestationFormat = credential.AttestationFormat,
                RegDate = DateTimeOffset.UtcNow,
                AaGuid = credential.AaGuid,
                Transports = credential.Transports,
                AuthenticatorAttachment = credential.AuthenticatorAttachment,
                UvInitialized = credential.UvInitialized,
                IsBackupEligible = credential.IsBackupEligible,
                IsBackedUp = credential.IsBackedUp,
                AttestationObject = credential.AttestationObject,
                AttestationClientDataJson = credential.AttestationClientDataJson,
                IsDiscoverable = response.ClientExtensionResults?.CredProps?.Rk
            });

            return options.User.Name;
        }

        /// <summary>Sign-in, step 1: the options for <c>navigator.credentials.get()</c>, as JSON.</summary>
        public string CreateSignInOptions(string userName)
        {
            Fido2User user = FindUser(userName);

            List<PublicKeyCredentialDescriptor> allowedCredentials = _store.GetCredentialsByUser(user)
                .Select(credential => credential.Descriptor)
                .ToList();

            if (allowedCredentials.Count == 0)
            {
                throw new InvalidOperationException("This user has no passkey yet. Register one first.");
            }

            AssertionOptions options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
            {
                AllowedCredentials = allowedCredentials,
                UserVerification = UserVerificationRequirement.Preferred
            });

            return options.ToJson();
        }

        /// <summary>
        /// Sign-in, step 2: verifies the browser's response against the options from step 1 and updates the stored
        /// credential (signature counter, backup state). <paramref name="userName"/> is the user step 1 was for; the
        /// credential must belong to that user.
        /// </summary>
        public async Task CompleteSignInAsync(string userName, string optionsJson, string responseJson, CancellationToken cancellationToken)
        {
            Fido2User user = FindUser(userName);
            AssertionOptions options = AssertionOptions.FromJson(optionsJson);
            AuthenticatorAssertionRawResponse response = Deserialize(responseJson, FidoModelSerializerContext.Default.AuthenticatorAssertionRawResponse);

            // The library already accepts only credentials listed in the options; this ties the result to the user
            // the session asked for as well.
            StoredCredential storedCredential = _store.GetCredentialsByUser(user)
                .FirstOrDefault(credential => credential.Id.SequenceEqual(response.RawId))
                ?? throw new InvalidOperationException("This passkey is not registered for this user.");

            VerifyAssertionResult result = await _fido2.MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = response,
                OriginalOptions = options,
                StoredPublicKey = storedCredential.PublicKey,
                StoredSignatureCounter = storedCredential.SignCount,
                StoredBackupEligible = storedCredential.IsBackupEligible,
                StoredAaGuid = storedCredential.AaGuid,
                IsUserHandleOwnerOfCredentialIdCallback = IsUserHandleOwnerOfCredentialIdAsync
            }, cancellationToken);

            _store.UpdateCredentialRecord(result);
        }

        /// <summary>What the dashboard shows for a signed-in user.</summary>
        public DashboardViewModel GetDashboard(string userName)
        {
            Fido2User user = FindUser(userName);

            List<CredentialViewModel> credentials = _store.GetCredentialsByUser(user)
                .OrderBy(credential => credential.RegDate)
                .Select(credential => new CredentialViewModel
                {
                    CredentialId = ToBase64Url(credential.Id),
                    RegisteredAt = credential.RegDate,
                    AttestationFormat = credential.AttestationFormat,
                    AuthenticatorAttachment = credential.AuthenticatorAttachment?.ToString() ?? "unknown",
                    Aaguid = credential.AaGuid,
                    SignatureCounter = credential.SignCount,
                    IsBackedUp = credential.IsBackedUp,
                    IsDiscoverable = credential.IsDiscoverable
                })
                .ToList();

            return new DashboardViewModel
            {
                UserName = user.Name,
                DisplayName = user.DisplayName,
                Credentials = credentials
            };
        }

        private async Task<bool> IsCredentialIdUniqueAsync(IsCredentialIdUniqueToUserParams args, CancellationToken cancellationToken)
        {
            List<Fido2User> owners = await _store.GetUsersByCredentialIdAsync(args.CredentialId, cancellationToken);
            return owners.Count == 0;
        }

        private async Task<bool> IsUserHandleOwnerOfCredentialIdAsync(IsUserHandleOwnerOfCredentialIdParams args, CancellationToken cancellationToken)
        {
            List<StoredCredential> credentials = await _store.GetCredentialsByUserHandleAsync(args.UserHandle, cancellationToken);
            return credentials.Exists(credential => credential.Id.SequenceEqual(args.CredentialId));
        }

        private Fido2User FindUser(string userName)
        {
            return _store.GetUser(RequireUserName(userName))
                ?? throw new InvalidOperationException("This username is not registered.");
        }

        private static string RequireUserName(string userName)
        {
            if (string.IsNullOrWhiteSpace(userName))
            {
                throw new ArgumentException("Enter a username.", nameof(userName));
            }

            return userName.Trim();
        }

        private static T Deserialize<T>(string json, JsonTypeInfo<T> typeInfo) where T : class
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                throw new ArgumentException("The request body is empty.", nameof(json));
            }

            return JsonSerializer.Deserialize(json, typeInfo)
                ?? throw new ArgumentException("The request body is not a WebAuthn response.", nameof(json));
        }

        private static byte[] NewUserHandle()
        {
            byte[] handle = new byte[32];

            using (RandomNumberGenerator random = RandomNumberGenerator.Create())
            {
                random.GetBytes(handle);
            }

            return handle;
        }

        private static string ToBase64Url(byte[] value)
        {
            return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }
}
