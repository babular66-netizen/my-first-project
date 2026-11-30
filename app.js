async function openSettings() {
  const s = getLocalSettings();
  document.getElementById("autoReplyToggle").checked = !!s.autoReply;
  document.getElementById("notifSoundToggle").checked = !!s.notifSound;
  document.getElementById("autoReplyText").value = s.replyText || "";
  updateNotifPermLabel();
  document.getElementById("settingsModal").classList.add("open");
  checkServerStatus();

  try {
    const res = await fetch("/api/settings", { headers: { "x-app-pin": PIN } });
    if (res.ok) {
      const data = await res.json();
      document.getElementById("autoReplyToggle").checked = Boolean(data.autoReplyEnabled);
      document.getElementById("autoReplyText").value = data.customReplyText || "";
      localStorage.setItem(SETTINGS_KEY, JSON.stringify({
        autoReply: Boolean(data.autoReplyEnabled),
        notifSound: s.notifSound,
        replyText: data.customReplyText || ""
      }));
    }
  } catch {}
}

async function saveSettings() {
  const autoReply = document.getElementById("autoReplyToggle").checked;
  const notifSound = document.getElementById("notifSoundToggle").checked;
  const replyText = document.getElementById("autoReplyText").value;
  localStorage.setItem(SETTINGS_KEY, JSON.stringify({ autoReply, notifSound, replyText }));
  if (notifSound) requestNotifPermission();

  try {
    await fetch("/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-app-pin": PIN },
      body: JSON.stringify({
        autoReplyEnabled: autoReply,
        customReplyText: replyText
      })
    });
  } catch {}

  closeSettings();
  alert("Settings သိမ်းဆည်းပြီးပါပြီ။");
}