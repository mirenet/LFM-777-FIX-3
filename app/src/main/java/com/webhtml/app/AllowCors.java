package com.webhtml.app;

import android.content.Context;
import android.os.Build;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;

import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AllowCors {

    private final Context context;
    private final String fallbackUserAgent;
    private volatile String cachedWebViewUserAgent = "";

    private static final Pattern FILENAME_STAR_PATTERN =
            Pattern.compile("filename\\*=[^']*'[^']*'([^;\\s]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILENAME_QUOTED_PATTERN =
            Pattern.compile("filename\\s*=\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILENAME_PLAIN_PATTERN =
            Pattern.compile("filename\\s*=\\s*([^;\\s]+)", Pattern.CASE_INSENSITIVE);

    public AllowCors(Context context, String defaultUserAgent) {
        this.context = context;
        this.fallbackUserAgent = defaultUserAgent != null ? defaultUserAgent : "";
        refreshWebViewUserAgent();
    }

    public void refreshWebViewUserAgent() {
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

    private static int parseAbortTimeoutMsFromFragment(String fragment) {
        if (fragment == null || fragment.isEmpty() || !fragment.contains("ab=")) {
            return 0;
        }
        try {
            String[] abParts = fragment.split("ab=", 2);
            if (abParts.length > 1) {
                String rawAb = URLDecoder.decode(abParts[1].split("&")[0], "UTF-8").trim();
                long seconds = Long.parseLong(rawAb);
                if (seconds <= 0) return 0;
                return (int) Math.min(seconds * 1000L, Integer.MAX_VALUE);
            }
        } catch (Exception ignored) {}
        return 0;
    }

    private static void applyStandardHeaders(HttpURLConnection connection, String finalUa) {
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

    private static WebResourceResponse buildTimeoutResponse() {
        byte[] bodyBytes = "{\"error\":\"Request Timeout\"}".getBytes(StandardCharsets.UTF_8);
        InputStream bodyStream = new ByteArrayInputStream(bodyBytes);
        WebResourceResponse response = new WebResourceResponse("application/json", "UTF-8", bodyStream);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            response.setStatusCodeAndReasonPhrase(408, "Request Timeout");
            Map<String, String> headers = new HashMap<>();
            headers.put("Access-Control-Allow-Origin", "*");
            response.setResponseHeaders(headers);
        }
        return response;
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
        } catch (SocketTimeoutException e) {
            if (connection != null) {
                try {
                    connection.disconnect();
                } catch (Exception ignored) {}
            }
            return buildTimeoutResponse();
        } catch (Exception e) {
            if (connection != null) {
                try {
                    connection.disconnect();
                } catch (Exception ignored) {}
            }
            return null;
        }
    }
}
