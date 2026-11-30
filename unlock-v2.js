'use strict';

const form = document.querySelector('#unlock');
const password = document.querySelector('#password');
const status = document.querySelector('#status');
const submit = form.querySelector('button');
const decode = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));

function mountReview(html) {
  const review = document.createElement('iframe');
  review.title = 'CEP Wrapped review';
  review.setAttribute('sandbox', 'allow-scripts');
  review.hidden = true;
  review.srcdoc = html;

  return new Promise((resolve, reject) => {
    function cleanup() {
      clearTimeout(timeout);
      window.removeEventListener('message', onReady);
    }
    function onReady(event) {
      if (event.source !== review.contentWindow || event.origin !== 'null' || event.data !== 'cep-review-ready') return;
      cleanup();
      form.closest('main').remove();
      review.hidden = false;
      review.focus();
      resolve();
    }
    const timeout = window.setTimeout(() => {
      cleanup();
      review.remove();
      reject(new Error('Review did not start.'));
    }, 6000);
    window.addEventListener('message', onReady);
    document.body.append(review);
  });
}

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
    const response = await fetch(form.dataset.review);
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

    await mountReview(new TextDecoder().decode(contents));
  } catch {
    status.textContent = 'The review could not load. Refresh the page and try again.';
  } finally {
    submit.disabled = false;
    if (password.isConnected) password.focus();
  }
});
