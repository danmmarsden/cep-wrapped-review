'use strict';

const form = document.querySelector('#unlock');
const password = document.querySelector('#password');
const status = document.querySelector('#status');
const submit = form.querySelector('button');
const decode = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (submit.disabled) return;
  if (!window.isSecureContext || !window.crypto?.subtle) {
    status.textContent = 'Open this page over HTTPS to unlock the review.';
    return;
  }

  const entered = password.value;
  password.value = '';
  submit.disabled = true;
  status.textContent = 'Unlocking…';
  try {
    const response = await fetch('./review.enc');
    if (!response.ok) throw new Error('Missing encrypted review');
    const { salt, iv, iterations, ciphertext } = await response.json();
    const material = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(entered), 'PBKDF2', false, ['deriveKey']
    );
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: decode(salt), iterations },
      material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    let contents;
    try {
      contents = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: decode(iv) }, key, decode(ciphertext)
      );
    } catch {
      status.textContent = 'That passphrase did not unlock the draft.';
      return;
    }

    const review = document.createElement('iframe');
    review.title = 'CEP Wrapped review';
    review.setAttribute('sandbox', 'allow-scripts');
    review.srcdoc = new TextDecoder().decode(contents);
    document.body.replaceChildren(review);
    review.focus();
  } catch {
    status.textContent = 'The review could not load. Refresh the page and try again.';
  } finally {
    submit.disabled = false;
    if (password.isConnected) password.focus();
  }
});
