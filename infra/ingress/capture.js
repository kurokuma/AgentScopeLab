// Everything an exchange carried, for the raw_values log. Bodies are base64 because they may hold any byte.
function text(value) {
    return JSON.stringify(value);
}

function requestHeaders(r) {
    return text(r.rawHeadersIn);
}

function responseHeaders(r) {
    const sent = r.rawHeadersOut;
    const present = sent.map((pair) => pair[0].toLowerCase());
    // Nginx keeps these outside its header list.
    ['Content-Type', 'Content-Length'].forEach((name) => {
        const value = r.headersOut[name];
        if (value && present.indexOf(name.toLowerCase()) < 0) {
            sent.push([name, String(value)]);
        }
    });
    return text(sent);
}

function requestBody(r) {
    try {
        return r.requestBuffer ? r.requestBuffer.toString('base64') : '';
    } catch (e) {
        return '';
    }
}

// One base64 text per chunk, separated by commas.
function responseBody(r, data, flags) {
    if (data.length) {
        r.variables.lab_response_body += data.toString('base64') + ',';
    }
    r.sendBuffer(data, flags);
}

export default {requestHeaders, responseHeaders, requestBody, responseBody};
