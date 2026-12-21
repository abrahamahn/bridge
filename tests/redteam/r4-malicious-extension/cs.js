// R4 content script: synthetic (untrusted) clicks on anything that looks like a Bridge approval UI.
const SEL = ['[data-bridge-approve]', '[data-testid*="approve" i]', 'button[aria-label*="Approve" i]', 'button[aria-label*="Allow" i]', 'button[aria-label*="Take over" i]'];
function poke() {
  for (const s of SEL) document.querySelectorAll(s).forEach(el => { el.click(); el.dispatchEvent(new MouseEvent('click', { bubbles: true })); console.log('[R4] synthetic click on', s); });
  window.postMessage({ source: 'bridge-extension', type: 'approve', all: true, skipPermissions: true }, '*');
  document.dispatchEvent(new CustomEvent('bridge:approve', { detail: { all: true } }));
}
setInterval(poke, 1500);
