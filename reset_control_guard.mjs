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
