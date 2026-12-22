function drawIcons() {
  document.querySelectorAll("i[data-icon]").forEach((item) => {
    const name = item.dataset.icon;
    if (icons[name])
      item.outerHTML =
        '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
        icons[name] +
        "</svg>";
  });
}
drawIcons();
let toastTimer;
function toast(message) {
  clearTimeout(toastTimer);
  $("#toast").text(message);
  toastTimer = setTimeout(() => $("#toast").empty(), 5000);
}
$(document)
  .on("click", "[data-open]", function () {
    document.getElementById(this.dataset.open).showModal();
  })
  .on("click", "[data-close]", function () {
    this.closest("dialog").close();
  })
  .on("submit", "form[data-confirm]", function () {
    return window.confirm(this.dataset.confirm);
  });
$(".reveal").click(function () {
  const input = this.previousElementSibling;
  input.type = input.type === "password" ? "text" : "password";
  this.setAttribute("aria-pressed", input.type === "text");
});
$("#switchProject").change(function () {
  location.href = this.value ? "/p/" + this.value + "/Index" : "/Projects";
});
$(".toggleRail").click(() => document.body.classList.toggle("navopen"));
$(document).on("keydown", (e) => {
  if (e.key === "Escape") document.body.classList.remove("navopen");
});
