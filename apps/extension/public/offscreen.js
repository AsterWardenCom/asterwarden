chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type !== 'OFFSCREEN_CLEAR_CLIPBOARD') return;
  try {
    const el = document.getElementById('aw-clip-clear');
    if (el) {
      el.value = ' ';
      el.select();
      document.execCommand('copy');
      el.value = '';
      el.select();
      document.execCommand('copy');
    }
    sendResponse({ ok: true });
  } catch (err) {
    sendResponse({ ok: false, error: String(err) });
  }
  return true;
});
