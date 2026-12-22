(() => {
  "use strict";

  const REQUEST_TIMEOUT_MS = 25000;

  // fetch() rejects with a TypeError when the network or server is unreachable.
  function isNetworkError(error) {
    return error instanceof TypeError || (error && error.name === "TypeError");
  }

  async function runRecon(target) {
    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    try {
      const response = await fetch("/api/recon", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: JSON.stringify({ target }),
        signal: controller.signal
      });
      const data = await response.json().catch(() => null);
      if (!data || typeof data !== "object") {
        throw new Error("NetRecon returned a response that could not be read. Try again.");
      }
      if (!response.ok || data.ok === false) {
        const err = new Error(data.error || "Request failed with status " + response.status + ".");
        err.status = response.status;
        throw err;
      }
      return data;
    } catch (error) {
      if (error && error.name === "AbortError") {
        const timeoutErr = new Error("The check took too long and was stopped. Try again.");
        timeoutErr.status = 408;
        throw timeoutErr;
      }
      if (isNetworkError(error)) {
        const netErr = new Error(
          navigator.onLine === false
            ? "You are offline. Connect to the internet and try again."
            : "Could not reach NetRecon. Check your connection and try again."
        );
        netErr.status = 0;
        netErr.network = true;
        throw netErr;
      }
      throw error;
    } finally {
      window.clearTimeout(timeoutId);
    }
  }

  window.NetReconApi = { runRecon };
})();
