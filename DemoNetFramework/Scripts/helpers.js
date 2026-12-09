// Helpers shared by the demo pages (from the ASP.NET Core demo, Demo/wwwroot/js/helpers.js).

/**
 * Escapes a value for use in HTML text or in a quoted attribute. Every string the server or an authenticator
 * supplies goes through this before it is concatenated into markup.
 */
function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function showErrorAlert(message, error) {
    let footer = '';
    if (error) {
        // sweetalert2 renders the footer as HTML, unlike the text.
        footer = escapeHtml('exception: ' + error.toString());
    }
    Swal.fire({
        icon: 'error',
        title: 'Error',
        text: message,
        footer: footer
    });
}

/** Shows the "browser does not support WebAuthn" banner when the API is missing. */
function detectFIDOSupport() {
    if (window.PublicKeyCredential === undefined || typeof window.PublicKeyCredential !== 'function') {
        const el = document.getElementById('notSupportedWarning');
        if (el) {
            el.style.display = 'block';
        }
    }
}

document.addEventListener('DOMContentLoaded', detectFIDOSupport);
