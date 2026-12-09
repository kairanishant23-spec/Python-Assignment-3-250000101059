/**
 * dashboard.js — Client-side helpers for the Honeypot System UI.
 */

document.addEventListener("DOMContentLoaded", function () {
    // Auto-hide flash messages after 4 seconds so they don't clutter the screen
    const flashMessages = document.querySelectorAll(".flash-message");
    flashMessages.forEach(function (msg) {
        setTimeout(function () {
            msg.style.transition = "opacity 0.4s ease";
            msg.style.opacity = "0";
            setTimeout(function () {
                msg.remove();
            }, 400);
        }, 4000);
    });
});
