/** True in the Windows build (WebView2 reports "Windows NT" in its user agent).
 * Synchronous, so screens can pick platform texts before the app info loads. */
export const IS_WINDOWS = typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);
