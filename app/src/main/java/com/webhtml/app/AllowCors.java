package com.webhtml.app;

import android.content.Context;
import android.os.Build;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;

import androidx.annotation.Keep;

import org.json.JSONObject;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AllowCors {

    private final Context context;
    private final WebView webView;
    private final String fallbackUserAgent;
    private volatile String cachedWebViewUserAgent = "";

    private final Semaphore fetchSlots = new Semaphore(1);
    private final ExecutorService fetchExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService disconnectExecutor = Executors.newSingleThreadExecutor();
    private final ConcurrentHashMap<String, HttpURLConnection> activeConnections = new ConcurrentHashMap<>();

    private static final Pattern FILENAME_STAR_PATTERN =
            Pattern.compile("filename\\*=[^']*'[^']*'([^;\\s]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILENAME_QUOTED_PATTERN =
            Pattern.compile("filename\\s*=\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILENAME_PLAIN_PATTERN =
            Pattern.compile("filename\\s*=\\s*([^;\\s]+)", Pattern.CASE_INSENSITIVE);

    private static final String FETCH_BRIDGE_JS =
            "(() => {" +
            "  window.webhtml = true;" +
            "  if (!window.fetch || window.__allowCorsInstalled) return;" +
            "  window.__allowCorsInstalled = true;" +
            "  const nativeFetch = window.fetch.bind(window);" +
            "  window.__corsFetchCbs = window.__corsFetchCbs || {};" +
            "  window.fetch = function (input, init = {}) {" +
            "    const url = typeof input === 'string' ? input : (input && input.url) || '';" +
            "    const hasBangUaValue = /(?:^|)#!ua=[^&#]+/.test(url);" +
            "    const canBridge = Boolean(" +
            "      window.webhtml &&" +
            "      window.AllowCORSBridge &&" +
            "      typeof window.AllowCORSBridge.fetchWithFragmentUa === 'function' &&" +
            "      location.protocol === 'file:' &&" +
            "      /^https?:\\/\\//i.test(url) &&" +
            "      hasBangUaValue" +
            "    );" +
            "    if (!canBridge) {" +
            "      return nativeFetch(input, init);" +
            "    }" +
            "    const signal = (init && init.signal) || (typeof input === 'object' && input && input.signal) || null;" +
            "    if (signal && signal.aborted) {" +
            "      return Promise.reject(new DOMException('The operation was aborted.', 'AbortError'));" +
            "    }" +
            "    return new Promise((resolve, reject) => {" +
            "      const id = 'cors_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);" +
            "      let settled = false;" +
            "      let onAbort = null;" +
            "      const cleanup = () => {" +
            "        if (window.__corsFetchCbs && id in window.__corsFetchCbs) {" +
            "          delete window.__corsFetchCbs[id];" +
            "        }" +
            "        if (signal && onAbort) {" +
            "          try { signal.removeEventListener('abort', onAbort); } catch (ignored) {}" +
            "          onAbort = null;" +
            "        }" +
            "      };" +
            "      onAbort = () => {" +
            "        if (settled) return;" +
            "        settled = true;" +
            "        cleanup();" +
            "        try {" +
            "          if (typeof window.AllowCORSBridge.abortFetch === 'function') {" +
            "            window.AllowCORSBridge.abortFetch(id);" +
            "          }" +
            "        } catch (ignored) {}" +
            "        reject(new DOMException('The operation was aborted.', 'AbortError'));" +
            "      };" +
            "      if (signal) {" +
            "        signal.addEventListener('abort', onAbort, { once: true });" +
            "      }" +
            "      window.__corsFetchCbs[id] = (status, bodyPayload, contentType, suggestedFilename, isNetworkError) => {" +
            "        const cb = window.__corsFetchCbs[id];" +
            "        if (window.__corsFetchCbs && id in window.__corsFetchCbs) {" +
            "          delete window.__corsFetchCbs[id];" +
            "        }" +
            "        if (!cb || settled) return;" +
            "        settled = true;" +
            "        if (signal && onAbort) {" +
            "          try { signal.removeEventListener('abort', onAbort); } catch (ignored) {}" +
            "          onAbort = null;" +
            "        }" +
            "        if (isNetworkError) {" +
            "          reject(new TypeError(bodyPayload || 'Failed to fetch'));" +
            "          return;" +
            "        }" +
            "        const mime = contentType || 'text/plain; charset=UTF-8';" +
            "        const headers = { 'Content-Type': mime };" +
            "        if (suggestedFilename) headers['X-Suggested-Filename'] = suggestedFilename;" +
            "        const payload = bodyPayload ?? '';" +
            "        bodyPayload = null;" +
            "        try {" +
            "          resolve(new Response(payload, {" +
            "            status: status," +
            "            statusText: status >= 200 && status < 300 ? 'OK' : 'Error'," +
            "            headers: headers" +
            "          }));" +
            "        } catch (err) {" +
            "          reject(err);" +
            "        }" +
            "      };" +
            "      try {" +
            "        const method = (init && init.method) || (typeof input === 'object' && input && input.method) || 'GET';" +
            "        window.AllowCORSBridge.fetchWithFragmentUa(url, method, id);" +
            "      } catch (err) {" +
            "        if (settled) return;" +
            "        settled = true;" +
            "        cleanup();" +
            "        reject(err);" +
            "      }" +
            "    });" +
            "  };" +
            "})();";

    public AllowCors(Context context, WebView webView, String defaultUserAgent) {
        this.context = context;
        this.webView = webView;
        this.fallbackUserAgent = defaultUserAgent != null ? defaultUserAgent : "";
        refreshWebViewUserAgent();
    }

    private void refreshWebViewUserAgent() {
        if (context == null) return;
        try {
            String ua = WebSettings.getDefaultUserAgent(context);
            if (ua != null && !ua.trim().isEmpty()) {
                cachedWebViewUserAgent = ua.trim();
            }
        } catch (Exception ignored) {}
    }

    private String getWebViewUserAgent() {
        if (cachedWebViewUserAgent != null && !cachedWebViewUserAgent.isEmpty()) {
            return cachedWebViewUserAgent;
        }
        return fallbackUserAgent;
    }

    public void register() {
        if (webView != null) {
            refreshWebViewUserAgent();
            webView.addJavascriptInterface(this, "AllowCORSBridge");
        }
    }

    public void injectFetchHook(WebView targetView, String pageUrl) {
        if (targetView != null && pageUrl != null && pageUrl.startsWith("file://")) {
            refreshWebViewUserAgent();
            targetView.evaluateJavascript(FETCH_BRIDGE_JS, null);
        }
    }

    private static String extractFilenameFromContentDisposition(String disposition) {
        if (disposition == null || disposition.trim().isEmpty()) return "";
        try {
            Matcher starMatcher = FILENAME_STAR_PATTERN.matcher(disposition);
            if (starMatcher.find()) {
                return URLDecoder.decode(starMatcher.group(1).replace("\"", "").trim(), "UTF-8");
            }
            Matcher quotedMatcher = FILENAME_QUOTED_PATTERN.matcher(disposition);
            if (quotedMatcher.find()) {
                return quotedMatcher.group(1).trim();
            }
            Matcher plainMatcher = FILENAME_PLAIN_PATTERN.matcher(disposition);
            if (plainMatcher.find()) {
                return plainMatcher.group(1).replace("\"", "").trim();
            }
        } catch (Exception ignored) {}
        return "";
    }

    private static String extractCustomUaFromFragment(String fragment) {
        if (fragment == null || fragment.isEmpty() || !fragment.contains("ua=")) {
            return "";
        }
        try {
            String[] uaParts = fragment.split("ua=", 2);
            if (uaParts.length > 1) {
                return URLDecoder.decode(uaParts[1].split("&")[0], "UTF-8").trim();
            }
        } catch (Exception ignored) {}
        return "";
    }

    // ab= u sekundama (0 = bez limita; npr. ab=30 => 30000 ms)
    private static int parseAbortTimeoutMsFromFragment(String fragment) {
        if (fragment == null || fragment.isEmpty() || !fragment.contains("ab=")) {
            return 0;
        }
        try {
            String[] abParts = fragment.split("ab=", 2);
            if (abParts.length > 1) {
                String rawAb = URLDecoder.decode(abParts[1].split("&")[0], "UTF-8").trim();
                long seconds = Long.parseLong(rawAb);
                if (seconds <= 0) {
                    return 0;
                }
                long millis = seconds * 1000L;
                return (int) Math.min(millis, Integer.MAX_VALUE);
            }
        } catch (Exception ignored) {}
        return 0;
    }

    private void applyStandardHeaders(HttpURLConnection connection, String finalUa) {
        if (connection == null) return;
        if (finalUa != null && !finalUa.isEmpty()) {
            connection.setRequestProperty("User-Agent", finalUa);
        }
        String lowerUa = finalUa != null ? finalUa.toLowerCase(Locale.ROOT) : "";
        boolean isHtmlMode = lowerUa.contains("mozilla");
        if (isHtmlMode) {
            connection.setRequestProperty("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,image/*,*/*;q=0.8");
            connection.setRequestProperty("Accept-Language", "en-US,en;q=0.9");
            connection.setRequestProperty("Upgrade-Insecure-Requests", "1");
        } else {
            connection.setRequestProperty("Accept", "application/json, application/ld+json, text/plain, */*");
        }
    }

    private static final class ConnectionClosingInputStream extends FilterInputStream {
        private final HttpURLConnection connection;
        private volatile boolean closed = false;

        ConnectionClosingInputStream(InputStream in, HttpURLConnection connection) {
            super(in);
            this.connection = connection;
        }

        @Override
        public void close() throws IOException {
            if (closed) return;
            closed = true;
            try {
                super.close();
            } finally {
                if (connection != null) {
                    try {
                        connection.disconnect();
                    } catch (Exception ignored) {}
                }
            }
        }
    }

    public WebResourceResponse interceptRequest(WebResourceRequest request) {
        if (request == null || request.getUrl() == null) return null;

        String rawUrl = request.getUrl().toString();
        int hashIdx = rawUrl.indexOf('#');
        if (hashIdx == -1) return null;

        String fragment = rawUrl.substring(hashIdx + 1);
        if (fragment.startsWith("!ua=") || !fragment.contains("ua=")) {
            return null;
        }

        String cleanUrlStr = rawUrl.substring(0, hashIdx);
        String customUa = extractCustomUaFromFragment(fragment);
        int abortTimeoutMs = parseAbortTimeoutMsFromFragment(fragment);

        refreshWebViewUserAgent();
        final String finalUa = (!customUa.isEmpty() && customUa.length() < 300)
                ? customUa
                : getWebViewUserAgent();

        boolean isHtmlMode = finalUa.toLowerCase(Locale.ROOT).contains("mozilla");

        HttpURLConnection connection = null;
        try {
            URL url = new URL(cleanUrlStr);
            connection = (HttpURLConnection) url.openConnection();

            String reqMethod = (request.getMethod() != null && !request.getMethod().trim().isEmpty())
                    ? request.getMethod().trim().toUpperCase(Locale.ROOT)
                    : "GET";
            connection.setRequestMethod(reqMethod);
            connection.setInstanceFollowRedirects(true);
            connection.setConnectTimeout(abortTimeoutMs);
            connection.setReadTimeout(abortTimeoutMs);
            applyStandardHeaders(connection, finalUa);

            int statusCode = connection.getResponseCode();
            String contentTypeHeader = connection.getContentType();
            String mimeType = isHtmlMode ? "text/html" : "text/plain";
            String encoding = "UTF-8";

            if (contentTypeHeader != null && !contentTypeHeader.trim().isEmpty()) {
                String[] ctParts = contentTypeHeader.split(";");
                mimeType = ctParts[0].trim();
                for (int i = 1; i < ctParts.length; i++) {
                    String p = ctParts[i].trim().toLowerCase(Locale.ROOT);
                    if (p.startsWith("charset=")) {
                        String cs = ctParts[i].trim().substring("charset=".length()).trim();
                        if (!cs.isEmpty()) {
                            encoding = cs;
                        }
                    }
                }
            }

            InputStream rawStream = (statusCode >= 200 && statusCode < 400)
                    ? connection.getInputStream()
                    : connection.getErrorStream();

            if (rawStream == null) {
                connection.disconnect();
                return null;
            }

            InputStream managedStream = new ConnectionClosingInputStream(rawStream, connection);
            WebResourceResponse response = new WebResourceResponse(mimeType, encoding, managedStream);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                String reasonPhrase = connection.getResponseMessage();
                if (reasonPhrase == null || reasonPhrase.trim().isEmpty()) {
                    reasonPhrase = (statusCode >= 200 && statusCode < 300) ? "OK" : "Response";
                }
                response.setStatusCodeAndReasonPhrase(statusCode, reasonPhrase);

                Map<String, String> headers = new HashMap<>();
                headers.put("Access-Control-Allow-Origin", "*");
                String disposition = connection.getHeaderField("Content-Disposition");
                String suggestedFilename = extractFilenameFromContentDisposition(disposition);
                if (suggestedFilename != null && !suggestedFilename.isEmpty()) {
                    headers.put("X-Suggested-Filename", suggestedFilename);
                }
                response.setResponseHeaders(headers);
            }

            return response;
        } catch (Exception e) {
            if (connection != null) {
                try {
                    connection.disconnect();
                } catch (Exception ignored) {}
            }
            return null;
        }
    }

    @Keep
    @JavascriptInterface
    public void abortFetch(String callbackId) {
        if (callbackId == null || callbackId.isEmpty()) return;
        HttpURLConnection conn = activeConnections.remove(callbackId);
        if (conn != null) {
            disconnectExecutor.execute(() -> {
                try {
                    conn.disconnect();
                } catch (Exception ignored) {}
            });
        }
    }

    @Keep
    @JavascriptInterface
    public void fetchWithFragmentUa(String fullUrl, String method, String callbackId) {
        refreshWebViewUserAgent();

        fetchExecutor.execute(() -> {
            boolean acquired = false;
            int statusCode = 0;
            String body = "";
            String responseContentType = null;
            String suggestedFilename = "";
            boolean isNetworkError = false;
            HttpURLConnection connection = null;

            try {
                fetchSlots.acquire();
                acquired = true;

                String[] mainParts = fullUrl.split("#", 2);
                String cleanUrlStr = mainParts[0];
                String fragment = mainParts.length > 1 ? mainParts[1] : "";

                String customUa = extractCustomUaFromFragment(fragment);
                int abortTimeoutMs = parseAbortTimeoutMsFromFragment(fragment);

                final String finalUa;
                if (!customUa.isEmpty() && customUa.length() < 300) {
                    finalUa = customUa;
                } else {
                    finalUa = getWebViewUserAgent();
                }

                String lowerUa = finalUa.toLowerCase(Locale.ROOT);
                boolean isHtmlMode = lowerUa.contains("mozilla");

                URL url = new URL(cleanUrlStr);
                connection = (HttpURLConnection) url.openConnection();
                if (callbackId != null && !callbackId.isEmpty()) {
                    activeConnections.put(callbackId, connection);
                }

                String reqMethod = (method != null && !method.trim().isEmpty()) ? method.trim().toUpperCase(Locale.ROOT) : "GET";
                connection.setRequestMethod(reqMethod);
                applyStandardHeaders(connection, finalUa);

                connection.setInstanceFollowRedirects(true);
                connection.setConnectTimeout(abortTimeoutMs);
                connection.setReadTimeout(abortTimeoutMs);

                statusCode = connection.getResponseCode();
                responseContentType = connection.getContentType();
                if (responseContentType == null) {
                    responseContentType = isHtmlMode ? "text/html; charset=UTF-8" : "text/plain; charset=UTF-8";
                }

                String disposition = connection.getHeaderField("Content-Disposition");
                suggestedFilename = extractFilenameFromContentDisposition(disposition);

                InputStream inputStream = (statusCode >= 200 && statusCode < 400)
                        ? connection.getInputStream()
                        : connection.getErrorStream();

                if (inputStream != null) {
                    String encoding = "UTF-8";
                    int charsetIdx = responseContentType.toLowerCase(Locale.ROOT).indexOf("charset=");
                    if (charsetIdx != -1) {
                        String rawCharset = responseContentType.substring(charsetIdx + "charset=".length());
                        int semiIdx = rawCharset.indexOf(';');
                        if (semiIdx != -1) {
                            rawCharset = rawCharset.substring(0, semiIdx);
                        }
                        rawCharset = rawCharset.trim();
                        if (!rawCharset.isEmpty()) {
                            encoding = rawCharset;
                        }
                    }

                    StringBuilder sb = new StringBuilder();
                    try (InputStreamReader reader = new InputStreamReader(inputStream, encoding)) {
                        char[] buffer = new char[16384];
                        int read;
                        while ((read = reader.read(buffer)) != -1) {
                            sb.append(buffer, 0, read);
                        }
                    }
                    body = sb.toString();
                }
            } catch (Exception e) {
                isNetworkError = true;
                statusCode = 0;
                body = "Failed to fetch";
                responseContentType = "text/plain; charset=utf-8";
                suggestedFilename = "";
            } finally {
                if (callbackId != null && !callbackId.isEmpty()) {
                    activeConnections.remove(callbackId);
                }
                if (connection != null) {
                    try {
                        connection.disconnect();
                    } catch (Exception ignored) {}
                }
                if (acquired) {
                    fetchSlots.release();
                }
            }

            final int finalStatus = statusCode;
            final String finalBody = body;
            final String finalContentType = responseContentType;
            final String finalFilename = suggestedFilename;
            final boolean finalIsNetworkError = isNetworkError;

            if (webView != null) {
                webView.post(() -> {
                    String js = "window.__corsFetchCbs && window.__corsFetchCbs[" + JSONObject.quote(callbackId) + "] && "
                            + "window.__corsFetchCbs[" + JSONObject.quote(callbackId) + "]("
                            + finalStatus + ", "
                            + JSONObject.quote(finalBody) + ", "
                            + JSONObject.quote(finalContentType) + ", "
                            + JSONObject.quote(finalFilename) + ", "
                            + finalIsNetworkError + ");";
                    webView.evaluateJavascript(js, null);
                });
            }
        });
    }
}
