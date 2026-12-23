"use strict";

// Sign-in and first start (login.html). A file of its own: the page allows no inline script.
(() => {
  const setup = !!document.getElementById("pw2");
  const form = document.getElementById("login-form");
  const msg = document.getElementById("login-msg");
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    msg.className = "status login-msg";
    msg.textContent = "…";
    const pw = document.getElementById("pw1").value;
    let url = "/api/auth/login", body;
    if (setup) {
      if (pw !== document.getElementById("pw2").value) {
        msg.className = "status login-msg bad-text"; msg.textContent = "The two passwords differ."; return;
      }
      url = "/api/auth/setup"; body = { password: pw, code: document.getElementById("code").value };
    } else {
      body = { username: document.getElementById("user").value, password: pw, code: document.getElementById("otp").value };
    }
    try {
      const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", "X-DTX": "1" },
                                   body: JSON.stringify(body) });
      const j = await r.json().catch(() => ({}));
      if (j.need_code) {                       // the password is right: the second step
        document.getElementById("code-row").hidden = false;
        document.getElementById("otp").focus();
        msg.textContent = j.detail;
        return;
      }
      if (!r.ok) throw new Error(j.detail || j.error || r.statusText);
      location.href = "/";
    } catch (e) {
      msg.className = "status login-msg bad-text"; msg.textContent = e.message;
    }
  });
})();
