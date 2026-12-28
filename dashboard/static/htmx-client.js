/**
 * Offline-safe HTMX-compatible partial swapper for LAN/Lab environments (no CDN needed).
 * Supports hx-get, hx-post, hx-delete, hx-target, hx-swap, hx-confirm, submitter values, and X-CSRF-Token.
 */
(function () {
  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function applySwap(targetEl, html, swapMode) {
    if (!targetEl) return;
    var tpl = document.createElement("template");
    tpl.innerHTML = html;
    tpl.content.querySelectorAll("[hx-swap-oob]").forEach(function (oobEl) {
      var id = oobEl.getAttribute("id");
      var existing = id ? document.getElementById(id) : null;
      oobEl.removeAttribute("hx-swap-oob");
      if (existing) existing.outerHTML = oobEl.outerHTML;
      oobEl.remove();
    });
    var mainHtml = tpl.innerHTML;
    if (swapMode === "outerHTML") {
      targetEl.outerHTML = mainHtml;
    } else if (swapMode === "beforeend") {
      targetEl.insertAdjacentHTML("beforeend", mainHtml);
    } else if (swapMode === "afterbegin") {
      targetEl.insertAdjacentHTML("afterbegin", mainHtml);
    } else {
      targetEl.innerHTML = mainHtml;
    }
  }

  async function executeHx(el, method, url, body) {
    var confirmMsg = el.getAttribute("hx-confirm");
    if (confirmMsg && !window.confirm(confirmMsg)) {
      return;
    }

    var targetSel = el.getAttribute("hx-target");
    var swapMode = el.getAttribute("hx-swap") || "innerHTML";
    var targetEl = targetSel ? document.querySelector(targetSel) : el;

    var headers = {
      "HX-Request": "true",
      "X-CSRF-Token": getCsrfToken()
    };

    var fetchOpts = {
      method: method.toUpperCase(),
      headers: headers,
      credentials: "same-origin"
    };
    if (body) {
      fetchOpts.body = body;
    }

    el.setAttribute("aria-busy", "true");
    try {
      var resp = await fetch(url, fetchOpts);
      var redirect = resp.headers.get("HX-Redirect");
      if (redirect) {
        window.location.href = redirect;
        return;
      }
      var html = await resp.text();
      applySwap(targetEl, html, swapMode);
    } catch (err) {
      applySwap(
        targetEl,
        '<div class="alert danger">Không thể kết nối máy chủ. Vui lòng thử lại.</div>',
        "afterbegin"
      );
    } finally {
      el.removeAttribute("aria-busy");
    }
  }

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form || form.tagName !== "FORM") return;
    var method = form.hasAttribute("hx-post")
      ? "POST"
      : form.hasAttribute("hx-delete")
      ? "DELETE"
      : form.hasAttribute("hx-get")
      ? "GET"
      : null;
    if (!method) return;

    ev.preventDefault();
    var attr = "hx-" + method.toLowerCase();
    var url = form.getAttribute(attr);
    var formData = ev.submitter ? new FormData(form, ev.submitter) : new FormData(form);
    if (method === "GET") {
      var params = new URLSearchParams(formData).toString();
      executeHx(form, "GET", params ? url + "?" + params : url, null);
    } else {
      executeHx(form, method, url, formData);
    }
  });

  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[hx-post], [hx-get], [hx-delete]");
    if (!btn || btn.tagName === "FORM") return;
    var method = btn.hasAttribute("hx-post")
      ? "POST"
      : btn.hasAttribute("hx-delete")
      ? "DELETE"
      : "GET";
    var attr = "hx-" + method.toLowerCase();
    var url = btn.getAttribute(attr);
    ev.preventDefault();
    executeHx(btn, method, url, null);
  });
})();
