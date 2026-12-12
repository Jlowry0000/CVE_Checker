// Minimal progressive-enhancement for the manual refresh / upload / match buttons.
(function () {
  "use strict";

  function setStatus(el, text, ok) {
    if (!el) return;
    el.textContent = text;
    // GCWeb palette: green for success, red for errors.
    // WCAG 1.4.3: darker green reaches ≥4.5:1 on the panel background.
    el.style.color = ok ? "#1e6b00" : "#d3080c";
  }

  // WCAG 4.1.2 / 3.3.2: expose the busy state of the control to assistive tech.
  function setBusy(btn, busy) {
    if (!btn) return;
    if (busy) {
      btn.setAttribute("aria-busy", "true");
    } else {
      btn.removeAttribute("aria-busy");
    }
  }

  var refreshBtn = document.getElementById("refresh-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", async function () {
      var status = document.getElementById("refresh-status");
      refreshBtn.disabled = true;
      setBusy(refreshBtn, true);
      setStatus(status, "Refreshing…", true);
      try {
        var res = await fetch("/api/refresh", { method: "POST" });
        var data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Request failed");
        setStatus(
          status,
          "Done: new " + data.new_count + ", updated " + data.updated_count +
            ", matched " + data.matched_count + ".",
          true
        );
        setTimeout(function () { window.location.reload(); }, 1200);
      } catch (err) {
        setStatus(status, "Error: " + err.message, false);
      } finally {
        refreshBtn.disabled = false;
        setBusy(refreshBtn, false);
      }
    });
  }

  var uploadForm = document.getElementById("upload-form");
  if (uploadForm) {
    uploadForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var status = document.getElementById("upload-status");
      var submitBtn = uploadForm.querySelector('button[type="submit"]');
      var data = new FormData(uploadForm);
      if (!data.get("deactivate_others")) data.set("deactivate_others", "false");
      setBusy(submitBtn, true);
      setStatus(status, "Uploading…", true);
      try {
        var res = await fetch("/api/inventory/lists", { method: "POST", body: data });
        var body = await res.json();
        if (!res.ok) throw new Error(body.detail || "Upload failed");
        setStatus(status, "Uploaded " + body.row_count + " rows.", true);
        setTimeout(function () { window.location.reload(); }, 1000);
      } catch (err) {
        setStatus(status, "Error: " + err.message, false);
      } finally {
        setBusy(submitBtn, false);
      }
    });
  }

  var urlForm = document.getElementById("url-form");
  if (urlForm) {
    urlForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var status = document.getElementById("url-status");
      var submitBtn = urlForm.querySelector('button[type="submit"]');
      var payload = {
        name: urlForm.elements["name"].value,
        url: urlForm.elements["url"].value,
        description: urlForm.elements["description"].value || null,
        deactivate_others: urlForm.elements["deactivate_others"].checked,
      };
      setBusy(submitBtn, true);
      setStatus(status, "Importing…", true);
      try {
        var res = await fetch("/api/inventory/lists/from-url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        var body = await res.json();
        if (!res.ok) throw new Error(body.detail || "Import failed");
        setStatus(status, "Imported " + body.row_count + " rows.", true);
        setTimeout(function () { window.location.reload(); }, 1000);
      } catch (err) {
        setStatus(status, "Error: " + err.message, false);
      } finally {
        setBusy(submitBtn, false);
      }
    });
  }

  var matchBtn = document.getElementById("match-btn");
  if (matchBtn) {
    matchBtn.addEventListener("click", async function () {
      var status = document.getElementById("match-status");
      matchBtn.disabled = true;
      setBusy(matchBtn, true);
      setStatus(status, "Matching…", true);

      try {
        var res = await fetch("/api/findings/run", { method: "POST" });
        var body = await res.json();
        if (!res.ok) throw new Error(body.detail || "Request failed");
        setStatus(status, body.message, true);
      } catch (err) {
        setStatus(status, "Error: " + err.message, false);
      } finally {
        matchBtn.disabled = false;
        setBusy(matchBtn, false);
      }
    });
  }
})();
