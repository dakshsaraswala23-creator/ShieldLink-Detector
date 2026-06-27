const express = require('express');
const cors = require('cors');
const { URL } = require('url');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
// Serve static frontend files from a folder named 'public'
app.use(express.static('public'));

// Helper function to analyze the URL
function analyzeURL(inputUrl) {
    let urlObj;
    try {
        urlObj = new URL(inputUrl);
    } catch (e) {
        return { safe: false, score: 100, reasons: ["Invalid URL format."] };
    }

    const hostname = urlObj.hostname;
    const reasons = [];
    let riskScore = 0; // Out of 100

    // 1. Check for insecure protocol
    if (urlObj.protocol === 'http:') {
        riskScore += 25;
        reasons.push("Uses insecure HTTP instead of HTTPS.");
    }

    // 2. Check for suspicious keywords in the domain
    const suspiciousKeywords = ['login', 'verify', 'bank', 'secure', 'update', 'free', 'gift', 'crypto', 'wallet'];
    suspiciousKeywords.forEach(word => {
        if (hostname.includes(word)) {
            riskScore += 30;
            reasons.push(`Contains urgent/suspicious keyword: "${word}"`);
        }
    });

    // 3. Check for typosquatting / lookalike characters (Leetspeak)
    const lookalikes = [/[0-9]o0le/, /pa1pa1/, /b4nk/];
    if (/[0-1o]/g.test(hostname) && (hostname.includes('g00g') || hostname.includes('1c11'))) {
        riskScore += 40;
        reasons.push("Potential typosquatting (looks like a spoofed brand name).");
    }

    // 4. Check for too many subdomains (common in phishing)
    const subdomainCount = hostname.split('.').length - 2;
    if (subdomainCount > 3) {
        riskScore += 20;
        reasons.push("Excessive number of subdomains, often used to hide the real destination.");
    }

    // Determine final safety status
    let status = "Safe";
    if (riskScore >= 60) {
        status = "Dangerous";
    } else if (riskScore > 0) {
        status = "Suspicious";
    }

    return {
        url: inputUrl,
        status: status,
        riskScore: Math.min(riskScore, 100),
        reasons: reasons.length > 0 ? reasons : ["No immediate red flags detected."]
    };
}

// API Endpoint for Link Detection
app.post('/api/check-link', async (req, res) => {
    const { url } = req.body;

    if (!url) {
        return res.status(400).json({ error: "URL is required" });
    }

    // Run local heuristic analysis
    const result = analyzeURL(url);

    /* OPTIONAL: Integrate Google Safe Browsing API here
    if (result.status === "Safe") {
        // You can fetch Google's API here to double-check global blacklists
    }
    */

    res.json(result);
});

app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});