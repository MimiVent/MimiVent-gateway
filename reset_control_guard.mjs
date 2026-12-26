/**
 * 在设备重置进行期间判定同一 requestId 控制请求的响应语义：
 * 只要原请求已进入或可能进入 execute（pending execute / interruptedUncertain / completed），
 * 就绝不能返回 commandPublished: false，避免 App 误清原 pending。
 */
export function resolveControlDuringReset({
  key,
  digest,
  completed,
  pending,
  interruptedUncertain,
}) {
  const old = completed?.get(key);
  if (old) {
    if (old.digest !== digest) {
      return {status: 409, body: {error: 'REQUEST_ID_CONFLICT', commandPublished: true}};
    }
    return {status: 200, body: old.response};
  }

  const interrupted = interruptedUncertain?.get(key);
  if (interrupted) {
    if (interrupted.digest !== digest) {
      return {status: 409, body: {error: 'REQUEST_ID_CONFLICT', commandPublished: true}};
    }
    return {status: 504, body: {error: 'DEVICE_AUTH_RESET_RESULT_UNKNOWN', commandPublished: true}};
  }

  const inFlight = pending?.get(key);
  if (inFlight) {
    if (inFlight.digest !== digest) {
      return {status: 409, body: {error: 'REQUEST_ID_CONFLICT', commandPublished: true}};
    }
    if (inFlight.phase !== 'prepare') {
      return {status: 504, body: {error: 'DEVICE_AUTH_RESET_RESULT_UNKNOWN', commandPublished: true}};
    }
    return {status: 409, body: {error: 'DEVICE_RESET_IN_PROGRESS', commandPublished: false}};
  }

  return {status: 409, body: {error: 'DEVICE_RESET_IN_PROGRESS', commandPublished: false}};
}

const unknownControlErrors = new Set(['REQUEST_BODY_UNKNOWN', 'REQUEST_UNKNOWN', 'REQUEST_IN_PROGRESS']);

/** Validate one final device ACK identically on the immediate and late paths. */
export function classifyControlAck(ack) {
  if (!ack || (ack.status !== 'applied' && ack.status !== 'rejected') ||
      !Number.isInteger(ack.httpStatus) || ack.httpStatus < 100 || ack.httpStatus > 599 ||
      !ack.body || typeof ack.body !== 'object' || Array.isArray(ack.body)) {
    return {valid: false, unknownError: null};
  }
  const statusValid = ack.status === 'applied'
    ? ack.httpStatus >= 200 && ack.httpStatus < 300
    : ack.httpStatus >= 400;
  if (!statusValid) return {valid: false, unknownError: null};
  const unknownError = isUnknownControlError(ack.body.error) ? ack.body.error : null;
  return {valid: true, unknownError};
}

export function isUnknownControlError(error) {
  return typeof error === 'string' && unknownControlErrors.has(error);
}
