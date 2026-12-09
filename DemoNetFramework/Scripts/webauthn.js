// The WebAuthn ceremonies, adapted from the ASP.NET Core demo (Demo/wwwroot/js/webauthn.js). The URLs come from the
// page (data-options-url and data-complete-url on each form, rendered with Url.Action), so the demo also works under
// a virtual directory in IIS.
//
// Both ceremonies have the same shape: ask the server for options, hand them to the browser, send the browser's
// answer back. The JSON forms of the WebAuthn types (WebAuthn Level 3) carry it in both directions:
// parseCreationOptionsFromJSON/parseRequestOptionsFromJSON on the way in, toJSON() on the way out.

async function postForm(url, fields) {
    const body = new FormData();
    for (const [key, value] of Object.entries(fields)) {
        if (value !== undefined && value !== null && value !== '') {
            body.append(key, value);
        }
    }

    const response = await fetch(url, { method: 'POST', body, headers: { 'Accept': 'application/json' } });
    return await response.json();
}

async function postJson(url, payload) {
    const response = await fetch(url, {
        method: 'POST',
        body: JSON.stringify(payload),
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' }
    });
    return await response.json();
}

/** The controllers report failures as { status: 'error', errorMessage }. */
function isServerError(result) {
    return result && result.status === 'error';
}

/** True when the user dismissed the browser's prompt, rather than anything going wrong. */
function isUserCancellation(error) {
    return error && (error.name === 'NotAllowedError' || error.name === 'AbortError');
}

function hasJsonSupport() {
    return typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function'
        && typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function';
}

function showPrompt(title) {
    Swal.fire({
        title: title,
        text: 'Follow your browser or device\'s prompt.',
        imageUrl: document.body.dataset.passkeyImage,
        showCancelButton: true,
        showConfirmButton: false
    });
}

/**
 * Registers a passkey.
 * @param {{ optionsUrl: string, completeUrl: string, userName: string, displayName: string }} config
 */
async function registerCeremony(config) {
    if (!hasJsonSupport()) {
        showErrorAlert('This browser is too old for this demo: it lacks the WebAuthn JSON methods.');
        return;
    }

    let options;
    try {
        options = await postForm(config.optionsUrl, { userName: config.userName, displayName: config.displayName });
    } catch (e) {
        showErrorAlert('Could not reach the server to start registration.', e);
        return;
    }

    if (isServerError(options)) {
        showErrorAlert(options.errorMessage);
        return;
    }

    showPrompt('Creating your passkey...');

    let credential;
    try {
        credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
    } catch (e) {
        if (isUserCancellation(e)) {
            Swal.close();
        } else {
            showErrorAlert('Could not create a passkey. This authenticator may already hold one for this user.', e);
        }
        return;
    }

    let result;
    try {
        result = await postJson(config.completeUrl, credential.toJSON());
    } catch (e) {
        showErrorAlert('Could not send the new passkey to the server.', e);
        return;
    }

    if (isServerError(result)) {
        showErrorAlert(result.errorMessage);
        return;
    }

    await Swal.fire({
        icon: 'success',
        title: 'Passkey registered',
        text: 'Now sign in with it as ' + result.userName + '.'
    });
}

/**
 * Signs in with a passkey; on success the browser goes to the URL the server returns.
 * @param {{ optionsUrl: string, completeUrl: string, userName: string }} config
 */
async function signInCeremony(config) {
    if (!hasJsonSupport()) {
        showErrorAlert('This browser is too old for this demo: it lacks the WebAuthn JSON methods.');
        return;
    }

    let options;
    try {
        options = await postForm(config.optionsUrl, { userName: config.userName });
    } catch (e) {
        showErrorAlert('Could not reach the server to start sign-in.', e);
        return;
    }

    if (isServerError(options)) {
        showErrorAlert(options.errorMessage);
        return;
    }

    showPrompt('Signing in with your passkey...');

    let credential;
    try {
        credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
    } catch (e) {
        if (isUserCancellation(e)) {
            Swal.close();
        } else {
            showErrorAlert(e.message ? e.message : String(e), e);
        }
        return;
    }

    let result;
    try {
        result = await postJson(config.completeUrl, credential.toJSON());
    } catch (e) {
        showErrorAlert('Could not send the sign-in to the server.', e);
        return;
    }

    if (isServerError(result)) {
        showErrorAlert(result.errorMessage);
        return;
    }

    window.location.href = result.redirectUrl;
}
