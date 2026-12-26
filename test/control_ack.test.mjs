import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyControlAck, isUnknownControlError } from '../reset_control_guard.mjs';

test('applied/rejected ACK validation is shared and preserves unknown outcomes', () => {
  assert.deepEqual(classifyControlAck({status: 'applied', httpStatus: 200, body: {ok: true}}),
    {valid: true, unknownError: null});
  assert.deepEqual(classifyControlAck({status: 'applied', httpStatus: 204, body: {released: true}}),
    {valid: true, unknownError: null});
  assert.deepEqual(classifyControlAck({status: 'rejected', httpStatus: 409, body: {error: 'DENIED'}}),
    {valid: true, unknownError: null});
  for (const error of ['REQUEST_BODY_UNKNOWN', 'REQUEST_UNKNOWN', 'REQUEST_IN_PROGRESS']) {
    assert.equal(isUnknownControlError(error), true);
    assert.deepEqual(classifyControlAck({status: 'rejected', httpStatus: 409, body: {error}}),
      {valid: true, unknownError: error});
  }
  for (const ack of [
    {status: 'applied', httpStatus: 199, body: {ok: true}},
    {status: 'applied', httpStatus: 300, body: {ok: true}},
    {status: 'applied', httpStatus: 409, body: {error: 'REQUEST_UNKNOWN'}},
    {status: 'rejected', httpStatus: 399, body: {error: 'DENIED'}},
    {status: 'rejected', httpStatus: 200, body: {error: 'DENIED'}},
    {status: 'rejected', httpStatus: 409, body: null},
    {status: 'rejected', httpStatus: 409, body: []},
  ]) assert.equal(classifyControlAck(ack).valid, false);
});
