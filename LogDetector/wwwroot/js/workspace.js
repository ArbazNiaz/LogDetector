"use strict";
const main = document.getElementById("main");
const projectId = Number(main.dataset.project);
const tab = main.dataset.tab;
const base = "/p/" + projectId + "/";
const account = "logdetector." + main.dataset.account + ".";
const seenKey = account + projectId + ".seen";
const token = main.querySelector("[name=__RequestVerificationToken]").value;
let paused = false,
  page = 1,
  level = "",
  range = {};
let summary,
  chart,
  metric = "detections",
  style = "line";
const number = (n) => n.toLocaleString("en-US");
const explorer = (options) => "?tab=threats&" + $.param(options);

$.ajaxPrefilter((options, original, xhr) => {
  if (!options.crossDomain && options.type.toUpperCase() === "POST") {
    xhr.setRequestHeader("X-CSRF-TOKEN", token);
  }
});
$(document).ajaxError((event, xhr) => {
  if (xhr.statusText === "abort") return;
  if (xhr.status === 403 || xhr.status === 401) {
    location.replace("/Projects");
    return;
  }
  const message =
    xhr.status === 413
      ? "The file exceeds 25 MiB."
      : xhr.status === 404
        ? "This record is no longer available."
        : xhr.responseText && xhr.responseText.length < 160
          ? xhr.responseText
          : "Request failed. Refresh and try again.";
  const dialog = $("dialog[open] .modalbody");
  if (!dialog.length) return toast(message);
  dialog.find(".formError").remove();
  $('<p class="formError" role="alert">').text(message).prependTo(dialog);
});
function dateText(time, short = false) {
  const options = { hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
  if (!short) Object.assign(options, { year: "numeric", month: "short", day: "2-digit", second: "2-digit" });
  if (localStorage.getItem(account + "zone") !== "local") options.timeZone = "UTC";
  return new Date(time).toLocaleString("en-GB", options);
}
function decorate() {
  drawIcons();
  $("time[data-time]").each(function () {
    this.textContent = dateText(Number(this.dataset.time));
  });
  $(".zone").text(localStorage.getItem(account + "zone") === "local" ? "local" : "UTC");
}
$("#zone")
  .val(localStorage.getItem(account + "zone") || "utc")
  .change(function () {
    localStorage.setItem(account + "zone", this.value);
    toast("Time preference saved");
  });
$("#popups")
  .prop("checked", localStorage.getItem(account + "popups") !== "off")
  .change(function () {
    localStorage.setItem(account + "popups", this.checked ? "on" : "off");
    toast("Notifications updated");
  });
$("dialog").on("close", function () {
  this.querySelector("form")?.reset();
  $(this).find(".formError").remove();
});

// Keep filter values in the URL so back, refresh and shared links restore the same selection.
const form = document.getElementById("filters");
const params = new URLSearchParams(location.search);
if (form) {
  for (const input of form.elements) {
    if (input.name && params.has(input.name)) input.value = params.get(input.name);
  }
  page = Number(params.get("page")) || 1;
}
let pendingRows, searchTime;
function loadRows() {
  let query = { queue: true, severity: level, page, ...range };
  if (form) {
    query = { page };
    for (const [key, value] of new FormData(form)) if (value) query[key] = value;
    const scope = [];
    if (query.fileId) scope.push("File #" + query.fileId);
    if (query.ip) scope.push("Source " + query.ip);
    if (query.start && query.end) scope.push(dateText(+query.start) + " – " + dateText(+query.end));
    $("#scope").text(scope.join(" · ")).prop("hidden", !scope.length);
    history.replaceState(null, "", explorer(query));
    $("#download").attr("href", base + "Export?" + $.param(query));
  }
  pendingRows?.abort();
  pendingRows = $.get(base + "Rows", query, (html) => {
    $("#rows").html(html);
    $("#allOpen").attr("href", explorer({ state: "Open", severity: level, ...range }));
    decorate();
  });
}
function newSearch() {
  page = 1;
  loadRows();
}
$("#filters").submit((e) => {
  e.preventDefault();
  newSearch();
});
$("#filters select").change(newSearch);
$("#filters input[type=search]").on("input", () => {
  clearTimeout(searchTime);
  searchTime = setTimeout(newSearch, 220);
});
$("#reset").click(() => {
  form.reset();
  $("#filters input").val("");
  newSearch();
});
$(document).on("click", "[data-page]", function () {
  page = +this.dataset.page;
  loadRows();
});
$("[data-level]").click(function () {
  level = this.dataset.level;
  $("[data-level]").attr("aria-pressed", false);
  $(this).attr("aria-pressed", true);
  newSearch();
});
$(document).on("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (form) form.elements.search.focus();
    else location.href = "?tab=threats&focus=search";
  }
});
if (params.has("focus") && form) form.elements.search.focus();

// Overview counts, chart and drill-downs use the same UTC interval boundaries.
function plot() {
  if (!summary) return;
  const points = summary.points;
  const data = points.map((p) => p[metric]);
  $("#total").text(number(data.reduce((a, b) => a + b, 0)));
  $("#noData").prop("hidden", !!points.length);
  $("#chart").prop("hidden", !points.length);
  chart?.destroy();
  $("#peak").prop("hidden", true);
  if (!points.length) return;
  const peak = points[data.indexOf(Math.max(...data))];
  if (metric === "detections" && peak.detections) {
    $("#peak")
      .attr("href", explorer({ start: peak.start, end: peak.end }))
      .prop("hidden", false);
  }
  const canvas = document.getElementById("chart");
  const gradient = canvas.getContext("2d").createLinearGradient(0, 0, 0, 200);
  gradient.addColorStop(0, "rgba(52,99,245,.25)");
  gradient.addColorStop(1, "rgba(52,99,245,.01)");
  const daily = points[0].end - points[0].start >= 3600000;
  chart = new Chart(canvas, {
    type: style,
    data: {
      labels: points.map((p) =>
        daily ? dateText(p.start).slice(0, 6) + " " + dateText(p.start, true) : dateText(p.start, true),
      ),
      datasets: [
        {
          data,
          label: metric,
          borderWidth: 2,
          borderColor: "#305cf1",
          backgroundColor: style === "line" ? gradient : "#507aff",
          pointRadius: 0,
          pointHoverRadius: 4,
          tension: 0.22,
          fill: true,
        },
      ],
    },
    options: {
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", intersect: false },
      onClick(event, hits) {
        if (hits.length && metric === "detections") {
          const point = points[hits[0].index];
          location.href = explorer({ start: point.start, end: point.end });
        }
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => dateText(points[items[0].dataIndex].start),
          },
        },
      },
      scales: {
        x: { grid: { display: false }, ticks: { maxTicksLimit: daily ? 4 : 6, maxRotation: 0 } },
        y: {
          beginAtZero: true,
          border: { display: false },
          grid: { color: "#e9edf4" },
          ticks: { precision: 0, maxTicksLimit: 5 },
        },
      },
    },
  });
}
function breakdown() {
  const categories = summary.categories;
  $("#open").text(number(categories.reduce((sum, c) => sum + c.count, 0)));
  $("#high")
    .text(number(summary.high) + " high severity")
    .prop("hidden", !summary.high)
    .attr("href", explorer({ state: "Open", severity: "High", ...range }));
  const list = $(".typeRows").empty();
  if (!categories.length) list.append($('<p class="small">').text("No open threats in this range."));
  for (const c of categories) {
    const row = $('<a class="rank">').attr(
      "href",
      explorer({ state: "Open", category: c.category, ...range }),
    );
    row.append($("<span>").text(c.category));
    row.append(
      $('<span class="track">').append($("<i>").css("width", (100 * c.count) / categories[0].count + "%")),
    );
    row.append($("<b>").text(number(c.count)));
    list.append(row);
  }
}
let pendingSummary;
function overview() {
  pendingSummary?.abort();
  const hours = +$("#hours").val();
  pendingSummary = $.get(base + "Summary", { hours }, (result) => {
    summary = result;
    const p = result.points;
    range = hours && p.length ? { start: p[0].start, end: p[p.length - 1].end } : {};
    $("#asOf").text(
      p.length
        ? "· Through " +
            dateText(result.latest).slice(0, -3) +
            (localStorage.getItem(account + "zone") === "local" ? " local" : " UTC")
        : "",
    );
    plot();
    breakdown();
    loadRows();
  });
}
$("#hours").change(() => {
  page = 1;
  overview();
});
$("[data-metric],[data-chart]").click(function () {
  $(this).siblings().attr("aria-pressed", false);
  $(this).attr("aria-pressed", true);
  if (this.dataset.metric) metric = this.dataset.metric;
  else style = this.dataset.chart;
  plot();
});
$(".expand").click(function () {
  $(this).attr("aria-expanded", $(".types").toggleClass("more").hasClass("more"));
});

// AJAX partials are Razor views. User-supplied strings in JSON go through text(), never html().
function filterBlocks() {
  const q = $("#findBlock").val().trim().toLowerCase();
  const rows = $("#blocks .row");
  rows.each(function () {
    this.hidden = !this.textContent.toLowerCase().includes(q);
  });
  $("#noBlock").prop("hidden", !rows.length || rows.filter(":visible").length > 0);
}
$("#findBlock").on("input", filterBlocks);
let poll, pendingPanel;
function refresh() {
  if (tab === "overview") return overview();
  if (tab === "threats") return loadRows();
  if (tab === "monitor" && paused) return;
  const action = { files: "Files", blocks: "Blocks", monitor: "Feed" }[tab];
  if (!action) return;
  pendingPanel?.abort();
  pendingPanel = $.get(base + action, (html) => {
    $("#" + action.toLowerCase()).html(html);
    decorate();
    if (tab === "blocks") filterBlocks();
    clearTimeout(poll);
    if ($(".running").length) poll = setTimeout(refresh, 2500);
  });
}
$("#pause").click(function () {
  paused = !paused;
  this.textContent = paused ? "Resume updates" : "Pause updates";
  if (!paused) refresh();
});
$(document).on("click", "tr[data-id]", function () {
  $.get(base + "Detail", { id: this.dataset.id }, (html) => {
    $("#details .modalbody").html(html);
    decorate();
    document.getElementById("details").showModal();
  });
});
function change(action, data) {
  $.post(base + action, data).done(() => {
    document.querySelector("dialog[open]")?.close();
    refresh();
  });
}
$(document)
  .on("click", "[data-resolve]", function () {
    change("Resolve", { id: this.dataset.resolve, resolved: this.dataset.value });
  })
  .on("click", "[data-ip]", function () {
    document.getElementById("details").close();
    $("#blockForm input[name=ip]").val(this.dataset.ip);
    document.getElementById("block").showModal();
  })
  .on("click", "[data-delete]", function () {
    if (confirm("Delete this file, its findings and its traffic history? This cannot be undone."))
      change("DeleteFile", { id: this.dataset.delete });
  })
  .on("click", "[data-unblock]", function () {
    if (confirm("Remove this IP from the project blocklist?"))
      change("Unblock", { id: this.dataset.unblock });
  });
$("#blockForm").submit(function (e) {
  e.preventDefault();
  change("Block", $(this).serialize());
});
function upload(data) {
  $(".sample,#uploadForm button").prop("disabled", true);
  $("#uploadForm progress").prop("hidden", false).val(0);
  $.ajax({
    url: base + "Upload",
    type: "POST",
    data,
    processData: false,
    contentType: false,
    xhr() {
      const xhr = $.ajaxSettings.xhr();
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) $("#uploadForm progress").val((100 * e.loaded) / e.total);
      };
      return xhr;
    },
  })
    .done(() => {
      document.getElementById("upload").close();
      if (tab === "files") refresh();
      else location.href = "?tab=files";
    })
    .always(() => {
      $(".sample,#uploadForm button").prop("disabled", false);
      $("#uploadForm progress").prop("hidden", true);
    });
}
$("#uploadForm").submit(function (e) {
  e.preventDefault();
  upload(new FormData(this));
});
$(".sample").click(() => {
  const data = new FormData();
  data.append("sample", "true");
  upload(data);
});

function notifications(open = false) {
  $.get(base + "Notices", (items) => {
    const newest = items[0]?.id || 0;
    if (open) {
      const list = $("#notifications .modalbody").empty();
      if (!items.length) list.text("No project updates yet.");
      for (const item of items) {
        const row = $('<div class="row projectName">').text(item.message);
        row.append($("<small>").text(dateText(item.created)));
        list.append(row);
      }
      localStorage.setItem(seenKey, newest);
      document.getElementById("notifications").showModal();
    }
    $(".bell").toggleClass("notify", newest > Number(localStorage.getItem(seenKey)));
  });
}
$(".bell").click(() => notifications(true));
const hub = new signalR.HubConnectionBuilder().withUrl("/notificationHub").withAutomaticReconnect().build();
hub.on("Changed", (id, message) => {
  if (id !== projectId) return;
  if (localStorage.getItem(account + "popups") !== "off") toast(message);
  if (message === "The project was renamed.") {
    location.reload();
    return;
  }
  $(".bell").addClass("notify");
  refresh();
});
hub.on("Progress", (id, file) => {
  if (id === projectId)
    $('[data-file="' + file.id + '"] .running').text("Processing · " + file.progress + "%");
});
hub.on("AccessChanged", (id) => {
  if (id === projectId) location.replace("/Projects");
  else location.reload();
});
function offline() {
  $("#connection").text("Live updates disconnected. Retrying…").prop("hidden", false);
}
function connected() {
  $("#connection").prop("hidden", true);
  notifications();
  refresh();
}
function start() {
  hub
    .start()
    .then(connected)
    .catch(() => {
      refresh();
      offline();
      setTimeout(start, 5000);
    });
}
hub.onreconnecting(offline);
hub.onreconnected(connected);
hub.onclose(() => {
  offline();
  setTimeout(start, 5000);
});
start();
