const E404_PATTERN = /(?:^|\s)E404(?:\s|$)/u;

export const REGISTRY_PROPAGATION_RETRY_DELAYS_MS = Object.freeze([
  3_000,
  6_000,
  12_000,
  24_000,
  30_000,
  30_000,
]);
export const REGISTRY_PROPAGATION_MAX_WAIT_MS = 105_000;

export function isRegistryPropagationNotFound(error) {
  if (!error || typeof error !== "object") return false;
  if (error.code === "E404") return true;
  return E404_PATTERN.test(
    [error.stderr, error.stdout]
      .map((value) => boundedText(value))
      .filter(Boolean)
      .join("\n"),
  );
}

export async function readRegistryMetadataWithPropagation({
  read,
  retryDelaysMs = REGISTRY_PROPAGATION_RETRY_DELAYS_MS,
  sleep = defaultSleep,
}) {
  if (typeof read !== "function" || typeof sleep !== "function") {
    throw new TypeError("registry propagation adapters are required");
  }
  if (
    !Array.isArray(retryDelaysMs) ||
    retryDelaysMs.length > REGISTRY_PROPAGATION_RETRY_DELAYS_MS.length ||
    retryDelaysMs.some(
      (delay) => !Number.isSafeInteger(delay) || delay < 0 || delay > 30_000,
    ) ||
    retryDelaysMs.reduce((total, delay) => total + delay, 0) >
      REGISTRY_PROPAGATION_MAX_WAIT_MS
  ) {
    throw new TypeError("registry propagation retry schedule is invalid");
  }

  let waitedMs = 0;
  for (let attempt = 1; attempt <= retryDelaysMs.length + 1; attempt += 1) {
    try {
      return {
        attempts: attempt,
        metadata: await read(),
        waitedMs,
      };
    } catch (error) {
      if (!isRegistryPropagationNotFound(error)) throw error;
      const delay = retryDelaysMs[attempt - 1];
      if (delay === undefined) {
        throw new Error(
          `published package remained unavailable after ${attempt} registry reads`,
          { cause: error },
        );
      }
      await sleep(delay);
      waitedMs += delay;
    }
  }
  throw new Error("unreachable registry propagation state");
}

function boundedText(value) {
  if (typeof value === "string") return value.slice(0, 16_384);
  if (Buffer.isBuffer(value)) return value.toString("utf8", 0, 16_384);
  return "";
}

function defaultSleep(delayMs) {
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}
