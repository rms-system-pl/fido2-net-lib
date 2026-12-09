using System;

namespace Fido2Demo.NetFramework.Models
{
    /// <summary>One registered passkey, as the dashboard lists it.</summary>
    public sealed class CredentialViewModel
    {
        /// <summary>The credential ID, base64url-encoded.</summary>
        public string CredentialId { get; set; }

        public DateTimeOffset RegisteredAt { get; set; }

        /// <summary>The attestation statement format, "none" unless attestation was requested.</summary>
        public string AttestationFormat { get; set; }

        /// <summary>platform, cross-platform, or unknown when the browser did not say.</summary>
        public string AuthenticatorAttachment { get; set; }

        /// <summary>The authenticator model; all zeros when the authenticator does not disclose it.</summary>
        public Guid Aaguid { get; set; }

        public uint SignatureCounter { get; set; }

        /// <summary>Whether the passkey is synced (backed up) by its provider.</summary>
        public bool IsBackedUp { get; set; }

        /// <summary>Whether the passkey is discoverable; null when the browser did not report it.</summary>
        public bool? IsDiscoverable { get; set; }

        /// <summary>The first 16 characters of the credential ID, for the table.</summary>
        public string ShortCredentialId
        {
            get
            {
                return CredentialId.Length <= 16 ? CredentialId : CredentialId.Substring(0, 16) + "…";
            }
        }

        public string IsBackedUpText
        {
            get
            {
                return IsBackedUp ? "yes" : "no";
            }
        }

        public string IsDiscoverableText
        {
            get
            {
                if (!IsDiscoverable.HasValue)
                {
                    return "not reported";
                }

                return IsDiscoverable.Value ? "yes" : "no";
            }
        }

        public string RegisteredAtText
        {
            get
            {
                return RegisteredAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
            }
        }
    }
}
