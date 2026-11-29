const form = document.getElementById("scanForm");
const statusEl = document.getElementById("status");
const button = document.getElementById("scanBtn");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const url = document.getElementById("url").value.trim();
  const authorized = document.getElementById("authorized").checked;

  statusEl.className = "status";
  statusEl.textContent = "Scanning... this can take up to a minute.";
  button.disabled = true;

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url, authorized: authorized }),
    });
    const data = await res.json();
    if (!res.ok) {
      statusEl.className = "status error";
      statusEl.textContent = data.error || "Scan failed.";
      button.disabled = false;
      return;
    }
    window.location.href = "/report/" + data.id;
  } catch (err) {
    statusEl.className = "status error";
    statusEl.textContent = "Could not reach the server.";
    button.disabled = false;
  }
});