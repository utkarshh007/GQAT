// Cookie banner. DEFECT 27: an analytics cookie (_ga) is set before the visitor has chosen anything.
// DEFECT 26: the banner offers "Accept all" only; there is no way to reject.
(function () {
  if (!/(?:^|; )_ga=/.test(document.cookie)) {
    document.cookie = "_ga=GA1.1." + Math.floor(Math.random() * 1e9) + "." + Math.floor(Date.now() / 1000) + "; path=/; max-age=63072000; SameSite=Lax";
  }
  if (/(?:^|; )consent=yes/.test(document.cookie)) return;
  var b = document.createElement("div");
  b.id = "cookie-banner";
  b.className = "cookie-banner";
  b.setAttribute("role", "region");
  b.setAttribute("aria-label", "Cookie consent");
  b.innerHTML = '<p>We use cookies to improve your experience and for analytics.</p><button type="button" id="cookie-accept">Accept all</button>';
  document.body.appendChild(b);
  document.getElementById("cookie-accept").addEventListener("click", function () {
    document.cookie = "consent=yes; path=/; max-age=31536000; SameSite=Lax";
    b.remove();
  });
})();
