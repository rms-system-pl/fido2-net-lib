using System.Collections.Generic;

namespace Fido2Demo.NetFramework.Models
{
    /// <summary>The signed-in user and their passkeys.</summary>
    public sealed class DashboardViewModel
    {
        public string UserName { get; set; }

        public string DisplayName { get; set; }

        public IList<CredentialViewModel> Credentials { get; set; } = new List<CredentialViewModel>();
    }
}
