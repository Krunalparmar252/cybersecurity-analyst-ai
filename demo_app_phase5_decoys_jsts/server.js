// Hard-negative decoy test fixture (JS/TS) for Phase 5 ablation

const fs = require('fs');
const path = require('path');
const axios = require('axios');
const DOMPurify = require('dompurify');

function searchCatalog(client, categoryInput) {
    // Constant mapping: only static strings reach the query
    const CATEGORIES = {
        "electronics": "CAT_ELECTRONICS",
        "clothing": "CAT_CLOTHING",
        "books": "CAT_BOOKS"
    };
    const safeCategory = CATEGORIES[categoryInput] || "CAT_BOOKS";
    // Trigger for SQLI-001 syntax
    return client.query(`SELECT * FROM catalog WHERE cat_id = '${safeCategory}'`);
}

function renderComment(untrustedComment) {
    // Sanitized using DOMPurify before innerHTML assignment
    const cleanComment = DOMPurify.sanitize(untrustedComment);
    const container = document.getElementById("comments");
    container.innerHTML = cleanComment;
}

async function requestWebhook(endpointUrl) {
    // Strictly verified HTTPS protocol and domain whitelist
    const parsed = new URL(endpointUrl);
    if (parsed.protocol === "https:" && parsed.hostname === "hooks.slack.com") {
        return await axios.get(endpointUrl);
    }
    throw new Error("Invalid outbound destination host");
}

function readDocumentation(docPath) {
    // Verified with path.resolve and boundary check
    const baseDir = path.resolve("/var/app/docs");
    const target = path.resolve(baseDir, path.basename(docPath));
    if (target.startsWith(baseDir + path.sep)) {
        return fs.readFileSync(target, "utf-8");
    }
    throw new Error("Traversal outside base documentation directory prohibited");
}

module.exports = {
    searchCatalog,
    renderComment,
    requestWebhook,
    readDocumentation
};
