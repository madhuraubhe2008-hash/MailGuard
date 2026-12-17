
(() => {
    if (window.__mailGuardInitialized) {
        return;
    }

    window.__mailGuardInitialized = true;

    let currentEmailContainer = null;

    // --------------------------------------------------
    // 1. Find the currently opened Gmail message
    // --------------------------------------------------

    function findOpenEmail() {
        const main = document.querySelector('[role="main"]');

        if (!main) {
            return null;
        }

        // Gmail normally displays the actual message body
        // inside an element with the class "a3s".
        const messageBodies = Array.from(
            main.querySelectorAll(".a3s")
        );

        const visibleBodies = messageBodies.filter(element => {
            const rect = element.getBoundingClientRect();

            return (
                rect.width > 0 &&
                rect.height > 0 &&
                (element.innerText || "").trim().length > 20
            );
        });

        if (visibleBodies.length > 0) {
            // Prefer the last visible message body.
            // This helps when a conversation contains replies.
            return visibleBodies[visibleBodies.length - 1];
        }

        // Fallback for Gmail layouts where the body selector
        // is different. Avoid selecting the entire Gmail page.
        const messageElements = Array.from(
            main.querySelectorAll(
                '[role="listitem"] .ii.gt, .h7 .ii.gt'
            )
        );

        for (const element of messageElements) {
            const rect = element.getBoundingClientRect();

            if (
                rect.width > 0 &&
                rect.height > 0 &&
                (element.innerText || "").trim().length > 20
            ) {
                return element;
            }
        }

        return null;
    }

    // --------------------------------------------------
    // 2. Extract text from the email body only
    // --------------------------------------------------

    function getEmailContent(container) {
        if (!container) {
            return "";
        }

        return (container.innerText || "").trim();
    }

    // --------------------------------------------------
    // 3. Extract actual email links only
    // --------------------------------------------------

    function getEmailLinks(container) {
        if (!container) {
            return [];
        }

        // Search inside the selected message body only.
        // Do not search the surrounding Gmail interface.
        const links = Array.from(
            container.querySelectorAll("a[href]")
        );

        const uniqueUrls = new Set();

        for (const link of links) {
            try {
                const parsed = new URL(link.href);

                if (
                    parsed.protocol !== "http:" &&
                    parsed.protocol !== "https:"
                ) {
                    continue;
                }

                const hostname = parsed.hostname.toLowerCase();

                // Ignore Gmail's own navigation and account pages.
                // These are interface links, not email destinations.
                if (
                    hostname === "mail.google.com" ||
                    hostname === "accounts.google.com"
                ) {
                    continue;
                }

                uniqueUrls.add(parsed.href);

            } catch (error) {
                console.warn(
                    "MailGuard: Skipping an invalid email URL."
                );
            }
        }

        return Array.from(uniqueUrls).slice(0, 50);
    }

    // --------------------------------------------------
    // 4. Create the Scan with MailGuard button
    // --------------------------------------------------

    function createScanButton() {
        const button = document.createElement("button");

        button.id = "mailguard-scan-button";
        button.type = "button";
        button.textContent = "🛡 Scan with MailGuard";

        button.addEventListener("click", async () => {
            // Re-detect the message when clicked.
            const container = findOpenEmail();

            if (!container) {
                showNotice(
                    "Open an email first, then scan it.",
                    "warning"
                );

                return;
            }

            const emailText = getEmailContent(container);

            if (!emailText) {
                showNotice(
                    "MailGuard could not read the email content.",
                    "warning"
                );

                return;
            }

            const urls = getEmailLinks(container);

            console.log(
                "MailGuard: Email text extracted.",
                emailText.length,
                "characters"
            );

            console.log(
                "MailGuard: Email URLs extracted.",
                urls
            );

            button.disabled = true;
            button.textContent = "⏳ Analyzing email...";

            showPanel({
                loading: true
            });

            try {
                const response = await chrome.runtime.sendMessage({
                    action: "ANALYZE_EMAIL",
                    payload: {
                        email_text: emailText,
                        urls: urls
                    }
                });

                if (!response || !response.success) {
                    throw new Error(
                        response?.error ||
                        "Could not receive an analysis result."
                    );
                }

                showPanel({
                    result: response
                });

            } catch (error) {
                console.error(
                    "MailGuard analysis error:",
                    error
                );

                showPanel({
                    error: error.message ||
                        "Unable to analyze this email."
                });

            } finally {
                button.disabled = false;
                button.textContent = "🛡 Scan with MailGuard";
            }
        });

        return button;
    }

    // --------------------------------------------------
    // 5. Add the scan button to the Gmail interface
    // --------------------------------------------------

    function addButtonToGmail() {
        const main = document.querySelector('[role="main"]');

        if (!main) {
            removeScanButton();
            currentEmailContainer = null;
            return;
        }

        const emailContainer = findOpenEmail();

        if (!emailContainer) {
            removeScanButton();
            currentEmailContainer = null;
            return;
        }

        const existingButton = document.getElementById(
            "mailguard-scan-button"
        );

        if (
            emailContainer === currentEmailContainer &&
            existingButton
        ) {
            return;
        }

        currentEmailContainer = emailContainer;

        removeScanButton();

        const button = createScanButton();

        // Place the button near the Gmail message toolbar.
        const toolbar = main.querySelector('[role="toolbar"]');

        if (toolbar) {
            toolbar.appendChild(button);
        } else {
            main.prepend(button);
        }
    }

    function removeScanButton() {
        const existing = document.getElementById(
            "mailguard-scan-button"
        );

        if (existing) {
            existing.remove();
        }
    }

    // --------------------------------------------------
    // 6. Display a short notification
    // --------------------------------------------------

    function showNotice(message, type) {
        const panel = getOrCreatePanel();

        panel.className = `mailguard-panel ${type}`;
        panel.replaceChildren();

        const text = document.createElement("p");
        text.textContent = message;

        panel.appendChild(text);
        panel.style.display = "block";
    }

    // --------------------------------------------------
    // 7. Create or reuse the report panel
    // --------------------------------------------------

    function getOrCreatePanel() {
        let panel = document.getElementById(
            "mailguard-results-panel"
        );

        if (!panel) {
            panel = document.createElement("section");

            panel.id = "mailguard-results-panel";
            panel.className = "mailguard-panel";

            document.body.appendChild(panel);
        }

        return panel;
    }

    // --------------------------------------------------
    // 8. Display the security report
    // --------------------------------------------------

    function showPanel(state) {
        const panel = getOrCreatePanel();

        panel.className = "mailguard-panel";
        panel.replaceChildren();

        const heading = document.createElement("h2");

        heading.textContent = "MailGuard Security Report";

        panel.appendChild(heading);

        const closeButton = document.createElement("button");

        closeButton.textContent = "×";
        closeButton.className = "mailguard-close";
        closeButton.setAttribute(
            "aria-label",
            "Close report"
        );

        closeButton.addEventListener("click", () => {
            panel.style.display = "none";
        });

        panel.appendChild(closeButton);

        // Loading state
        if (state.loading) {
            const message = document.createElement("p");

            message.textContent =
                "Analyzing email content and links...";

            panel.appendChild(message);
            panel.style.display = "block";

            return;
        }

        // Error state
        if (state.error) {
            panel.classList.add("danger");

            const error = document.createElement("p");

            error.textContent = state.error;

            panel.appendChild(error);
            panel.style.display = "block";

            return;
        }

        const result = state.result;
        const email = result.email_analysis || {};

        // Overall results
        addResult(
            panel,
            "Overall risk",
            result.overall_risk ?? "Unavailable"
        );

        addResult(
            panel,
            "Email classification",
            email.result ?? "Unavailable"
        );

        addResult(
            panel,
            "Email phishing probability",
            email.prediction_probability != null
                ? `${email.prediction_probability}%`
                : "Unavailable"
        );

        addResult(
            panel,
            "Links analyzed",
            String(result.urls_checked ?? 0)
        );

        addResult(
            panel,
            "Phishing links detected",
            String(result.phishing_urls_found ?? 0)
        );

        const recommendation = document.createElement("p");

        recommendation.textContent =
            "Recommendation: " +
            (
                email.recommendation ??
                "Review the email carefully before interacting with it."
            );

        panel.appendChild(recommendation);

        // Link analysis section
        const linkHeading = document.createElement("h3");

        linkHeading.textContent = "Link analysis";

        panel.appendChild(linkHeading);

        const urlAnalyses = Array.isArray(result.url_analyses)
            ? result.url_analyses
            : [];

        if (urlAnalyses.length === 0) {
            const noLinks = document.createElement("p");

            noLinks.textContent =
                "No eligible HTTP or HTTPS links were analyzed.";

            panel.appendChild(noLinks);
        }

        for (const item of urlAnalyses) {
            const card = document.createElement("div");

            card.className = "mailguard-link-card";

            const url = document.createElement("p");

            url.textContent =
                item.url_text ??
                item.url ??
                "URL unavailable";

            url.className = "mailguard-url";

            const classification = document.createElement("p");

            classification.textContent =
                `${item.result ?? "Unknown"} — Risk: ` +
                `${item.risk_level ?? "Unknown"}`;

            const probability = document.createElement("p");

            if (
                typeof item.prediction_probability === "number"
            ) {
                probability.textContent =
                    "Phishing probability: " +
                    `${item.prediction_probability}%`;
            }

            card.appendChild(url);
            card.appendChild(classification);
            card.appendChild(probability);

            panel.appendChild(card);
        }

        panel.style.display = "block";
    }

    // --------------------------------------------------
    // 9. Safely add report fields
    // --------------------------------------------------

    function addResult(panel, label, value) {
        const row = document.createElement("p");

        const strong = document.createElement("strong");

        strong.textContent = `${label}: `;

        row.appendChild(strong);

        row.appendChild(
            document.createTextNode(String(value))
        );

        panel.appendChild(row);
    }

    // --------------------------------------------------
    // 10. Observe Gmail navigation and message changes
    // --------------------------------------------------

    let updateScheduled = false;

    const observer = new MutationObserver(() => {
        if (updateScheduled) {
            return;
        }

        updateScheduled = true;

        setTimeout(() => {
            updateScheduled = false;
            addButtonToGmail();
        }, 250);
    });

    observer.observe(document.body, {
        childList: true,
        subtree: true
    });

    addButtonToGmail();

})();
