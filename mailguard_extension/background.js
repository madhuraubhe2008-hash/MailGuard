const API_URL = "http://127.0.0.1:5000/api/analyze-email";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action !== "ANALYZE_EMAIL") {
        return;
    }

    analyzeEmail(message.payload)
        .then(result => sendResponse(result))
        .catch(error => {
            sendResponse({
                success: false,
                error: error.message || "Unable to connect to MailGuard."
            });
        });

    return true;
});

async function analyzeEmail(payload) {
    const response = await fetch(API_URL, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(payload)
    });

    const result = await response.json();

    if (!response.ok || !result.success) {
        throw new Error(
            result.error || "Email analysis failed."
        );
    }

    return result;
}