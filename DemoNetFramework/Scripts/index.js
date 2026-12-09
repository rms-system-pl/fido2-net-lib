// Wires the two forms on the home page to the ceremonies in webauthn.js.

document.getElementById('register').addEventListener('submit', function (event) {
    event.preventDefault();

    registerCeremony({
        optionsUrl: this.dataset.optionsUrl,
        completeUrl: this.dataset.completeUrl,
        userName: this.userName.value,
        displayName: this.displayName.value
    });
});

document.getElementById('signin').addEventListener('submit', function (event) {
    event.preventDefault();

    signInCeremony({
        optionsUrl: this.dataset.optionsUrl,
        completeUrl: this.dataset.completeUrl,
        userName: this.userName.value
    });
});
