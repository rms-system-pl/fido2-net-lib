using System;
using System.Collections.Generic;
using System.Configuration;
using System.Globalization;

using Fido2NetLib;

namespace Fido2Demo.NetFramework.Services
{
    /// <summary>
    /// Reads the relying party settings from the appSettings section of Web.config.
    /// </summary>
    public static class PasskeySettings
    {
        /// <summary>Builds the library configuration; a missing or malformed setting stops the application start.</summary>
        public static Fido2Configuration Load()
        {
            HashSet<string> origins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string origin in Required("fido2:Origins").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                origins.Add(origin.Trim());
            }

            return new Fido2Configuration
            {
                // The effective domain the passkeys are bound to, and every origin the pages are served from
                // (scheme, host and port). A response from any other origin is rejected.
                RPID = Required("fido2:RelyingPartyId"),
                RPName = Required("fido2:RelyingPartyName"),
                Origins = origins,
                TimestampDriftTolerance = int.Parse(Required("fido2:TimestampDriftTolerance"), NumberStyles.Integer, CultureInfo.InvariantCulture)
            };
        }

        private static string Required(string key)
        {
            string value = ConfigurationManager.AppSettings[key];

            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ConfigurationErrorsException("The appSettings key '" + key + "' is missing from Web.config.");
            }

            return value;
        }
    }
}
