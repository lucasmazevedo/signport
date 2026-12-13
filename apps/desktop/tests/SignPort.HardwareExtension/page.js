// SPDX-License-Identifier: GPL-3.0-or-later
const HOST = "org.signport.hardwareacceptance";
const element = (id) => document.getElementById(id);
let line = "";

async function send(action, payload) {
  const message = { protocol: 1, requestId: crypto.randomUUID(), action, payload };
  element("response").textContent = "waiting...";
  if (element("delay").checked) {
    await new Promise((done) => setTimeout(done, 5000));
  }
  const response = element("worker").checked
    ? await chrome.runtime.sendMessage(message)
    : await new Promise((done) =>
        chrome.runtime.sendNativeMessage(HOST, message, (answer) =>
          done(answer ?? { failed: chrome.runtime.lastError?.message }),
        ),
      );
  line = JSON.stringify(response);
  element("response").textContent = line;
  return response;
}

element("getVersion").onclick = () => send("getVersion", {});
element("getCapabilities").onclick = () => send("getCapabilities", {});
element("listCertificates").onclick = () => send("listCertificates", {});
element("readCertificate").onclick = async () => {
  const response = await send("readCertificate", { certificateSha256: element("fingerprint").value.trim() });
  if (response.success) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([line], { type: "application/json" }));
    link.download = "certificate.json";
    link.click();
  }
};
element("signHash").onclick = async () => {
  const file = element("command").files[0];
  if (file) {
    await send("signHash", JSON.parse(await file.text()));
  }
};
element("copy").onclick = () => navigator.clipboard.writeText(line);
