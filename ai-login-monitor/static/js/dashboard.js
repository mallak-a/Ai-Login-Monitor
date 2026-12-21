(function () {
    "use strict";

    const searchInput = document.getElementById("activitySearch");
    const filterButtons = document.querySelectorAll(".seg-btn[data-filter]");
    const tableBody = document.getElementById("activityTableBody");
    const rows = tableBody ? Array.from(tableBody.querySelectorAll("tr.attempt-row")) : [];
    const emptyState = document.getElementById("tableEmptyState");
    const resetFiltersBtn = document.getElementById("resetFiltersBtn");
    const visibleCountLabel = document.getElementById("visibleCountLabel");
    const exportCsvBtn = document.getElementById("exportCsvBtn");

    const drawer = document.getElementById("eventDrawer");
    const drawerBackdrop = document.getElementById("drawerBackdrop");
    const closeDrawerBtn = document.getElementById("closeDrawerBtn");
    const drawerTitle = document.getElementById("drawerTitle");
    const drawerUser = document.getElementById("drawerUser");
    const drawerStatus = document.getElementById("drawerStatus");
    const drawerIp = document.getElementById("drawerIp");
    const drawerPrediction = document.getElementById("drawerPrediction");
    const drawerAction = document.getElementById("drawerAction");
    const drawerTimestamp = document.getElementById("drawerTimestamp");
    const drawerExplanation = document.getElementById("drawerExplanation");
    const drawerExplanationBox = document.getElementById("drawerExplanationBox");
    const drawerJson = document.getElementById("drawerJson");

    const toast = document.getElementById("toast");
    let toastTimer = null;
    let activeFilter = "all";

    function showToast(message) {
        if (!toast) return;
        toast.textContent = message;
        toast.classList.add("is-visible");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {
            toast.classList.remove("is-visible");
        }, 2200);
    }

    function formatRelativeTime(isoString) {
        const date = new Date(isoString);
        if (Number.isNaN(date.getTime())) return "UTC";

        const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
        if (Math.abs(diffSec) < 45) return "just now";
        const mins = Math.round(diffSec / 60);
        if (Math.abs(mins) < 60) return mins > 0 ? mins + "m ago" : "in " + Math.abs(mins) + "m";
        const hours = Math.round(mins / 60);
        if (Math.abs(hours) < 24) return hours > 0 ? hours + "h ago" : "in " + Math.abs(hours) + "h";
        const days = Math.round(hours / 24);
        return days > 0 ? days + "d ago" : "in " + Math.abs(days) + "d";
    }

    document.querySelectorAll("[data-relative-ts]").forEach(function (el) {
        const iso = el.getAttribute("data-relative-ts");
        if (iso) {
            el.textContent = formatRelativeTime(iso);
        }
    });

    // Live 1-second countdown for active temporary block chips
    document.querySelectorAll("[data-block-countdown]").forEach(function (el) {
        let secs = Number(el.getAttribute("data-block-countdown") || 0);
        function render() {
            if (secs <= 0) {
                el.textContent = "(expired)";
                return false;
            }
            const m = Math.floor(secs / 60);
            const s = secs % 60;
            el.textContent = "(" + m + "m " + String(s).padStart(2, "0") + "s left)";
            return true;
        }
        if (render()) {
            const timer = setInterval(function () {
                secs -= 1;
                if (!render()) clearInterval(timer);
            }, 1000);
        }
    });

    function applyFilters() {
        const query = searchInput ? searchInput.value.trim().toLowerCase() : "";
        let visibleCount = 0;

        rows.forEach(function (row) {
            const username = (row.dataset.username || "").toLowerCase();
            const ip = (row.dataset.ip || "").toLowerCase();
            const explanation = (row.dataset.explanation || "").toLowerCase();
            const action = (row.dataset.action || "").toLowerCase();
            const status = row.dataset.status || "";
            const prediction = (row.dataset.prediction || "").toLowerCase();

            const matchesQuery =
                !query ||
                username.includes(query) ||
                ip.includes(query) ||
                action.includes(query) ||
                explanation.includes(query);

            let matchesStatus = true;
            if (activeFilter === "suspicious") {
                matchesStatus = prediction === "suspicious";
            } else if (activeFilter === "blocked") {
                matchesStatus = action === "temp blocked";
            } else if (activeFilter !== "all") {
                matchesStatus = status === activeFilter;
            }

            const visible = matchesQuery && matchesStatus;
            row.hidden = !visible;
            if (visible) visibleCount += 1;
        });

        if (visibleCountLabel) {
            visibleCountLabel.textContent =
                "Showing " + visibleCount + " of " + rows.length + " loaded events";
        }

        if (emptyState) {
            emptyState.hidden = visibleCount > 0;
        }
    }

    if (searchInput) {
        searchInput.addEventListener("input", applyFilters);
    }

    filterButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
            activeFilter = btn.dataset.filter || "all";
            filterButtons.forEach(function (b) {
                b.classList.toggle("is-active", b === btn);
            });
            applyFilters();
        });
    });

    if (resetFiltersBtn) {
        resetFiltersBtn.addEventListener("click", function () {
            if (searchInput) searchInput.value = "";
            activeFilter = "all";
            filterButtons.forEach(function (b) {
                b.classList.toggle("is-active", b.dataset.filter === "all");
            });
            applyFilters();
        });
    }

    document.querySelectorAll("[data-copy-ip]").forEach(function (btn) {
        btn.addEventListener("click", function (event) {
            event.stopPropagation();
            const ip = btn.getAttribute("data-copy-ip");
            if (!ip) return;

            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(ip).then(
                    function () {
                        showToast("Copied IP " + ip);
                    },
                    function () {
                        showToast("IP: " + ip);
                    }
                );
            } else {
                showToast("IP: " + ip);
            }
        });
    });

    function openDrawer(row) {
        if (!drawer || !drawerBackdrop) return;
        const idNum = String(row.dataset.id || "0").padStart(4, "0");
        const isSuccess = row.dataset.status === "success";
        const prediction = row.dataset.prediction || "Normal";
        const action = row.dataset.action || "Allowed";
        const risk = row.dataset.risk !== "" ? Number(row.dataset.risk) : null;
        const explanation = row.dataset.explanation || "No AI explanation recorded.";

        drawerTitle.textContent = "Event #" + idNum;
        drawerUser.textContent = row.dataset.username || "—";
        drawerStatus.textContent = isSuccess ? "Authenticated" : "Failed";
        drawerStatus.style.color = isSuccess ? "var(--success-ink)" : "var(--danger-ink)";
        drawerIp.textContent = row.dataset.ip || "—";
        drawerPrediction.textContent = risk !== null ? prediction + " (" + risk + "%)" : prediction;
        drawerPrediction.style.color =
            prediction === "Suspicious" || (risk !== null && risk >= 76)
                ? "var(--danger-ink)"
                : risk !== null && risk >= 41
                    ? "var(--warning-ink)"
                    : "var(--success-ink)";
        if (drawerAction) {
            drawerAction.textContent = action;
            drawerAction.style.color =
                action === "Temp Blocked"
                    ? "var(--danger-ink)"
                    : action === "Challenge Required"
                        ? "var(--warning-ink)"
                        : "var(--success-ink)";
        }
        drawerTimestamp.textContent = row.dataset.timestampDisplay || row.dataset.timestamp || "—";

        if (drawerExplanation) {
            drawerExplanation.textContent = explanation;
        }
        if (drawerExplanationBox) {
            drawerExplanationBox.classList.toggle(
                "is-suspicious",
                action === "Temp Blocked" || prediction === "Suspicious"
            );
        }

        const payload = {
            id: Number(row.dataset.id),
            username: row.dataset.username,
            ip_address: row.dataset.ip,
            timestamp: row.dataset.timestamp || null,
            success: isSuccess,
            prediction: prediction,
            risk_score: risk,
            action_taken: action,
            ai_explanation: explanation,
        };
        drawerJson.textContent = JSON.stringify(payload, null, 2);

        drawer.classList.add("is-open");
        drawerBackdrop.classList.add("is-open");
        drawer.setAttribute("aria-hidden", "false");
    }

    function closeDrawer() {
        if (!drawer || !drawerBackdrop) return;
        drawer.classList.remove("is-open");
        drawerBackdrop.classList.remove("is-open");
        drawer.setAttribute("aria-hidden", "true");
    }

    rows.forEach(function (row) {
        row.addEventListener("click", function () {
            openDrawer(row);
        });
    });

    if (closeDrawerBtn) closeDrawerBtn.addEventListener("click", closeDrawer);
    if (drawerBackdrop) drawerBackdrop.addEventListener("click", closeDrawer);

    document.addEventListener("keydown", function (event) {
        if (event.key === "/" && document.activeElement !== searchInput) {
            const tag = (document.activeElement && document.activeElement.tagName) || "";
            if (tag !== "INPUT" && tag !== "TEXTAREA") {
                event.preventDefault();
                if (searchInput) searchInput.focus();
            }
        } else if (event.key === "Escape") {
            closeDrawer();
        }
    });

    function csvCell(value) {
        const str = String(value == null ? "" : value);
        return '"' + str.replace(/"/g, '""') + '"';
    }

    if (exportCsvBtn) {
        exportCsvBtn.addEventListener("click", function () {
            const visibleRows = rows.filter(function (row) {
                return !row.hidden;
            });
            if (!visibleRows.length) {
                showToast("No visible rows to export");
                return;
            }

            const lines = [
                [
                    "id",
                    "username",
                    "ip_address",
                    "timestamp",
                    "outcome",
                    "prediction",
                    "risk_score_pct",
                    "action_taken",
                    "ai_explanation",
                ].join(","),
            ];
            visibleRows.forEach(function (row) {
                lines.push(
                    [
                        csvCell(row.dataset.id),
                        csvCell(row.dataset.username),
                        csvCell(row.dataset.ip),
                        csvCell(row.dataset.timestamp),
                        csvCell(row.dataset.status === "success" ? "Authenticated" : "Failed"),
                        csvCell(row.dataset.prediction || ""),
                        csvCell(row.dataset.risk || ""),
                        csvCell(row.dataset.action || ""),
                        csvCell(row.dataset.explanation || ""),
                    ].join(",")
                );
            });

            const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            link.href = url;
            link.download = "login-activity.csv";
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            URL.revokeObjectURL(url);
            showToast("Exported " + visibleRows.length + " events to CSV");
        });
    }
})();
