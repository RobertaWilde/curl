#ifndef HEADER_CURL_PIN_FAIL_H
#define HEADER_CURL_PIN_FAIL_H
/***************************************************************************
 *                                  _   _ ____  _
 *  Project                     ___| | | |  _ \| |
 *                             / __| | | | |_) | |
 *                            | (__| |_| |  _ <| |___
 *                             \___|\___/|_| \_\_____|
 *
 * Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
 *
 * This software is licensed as described in the file COPYING, which
 * you should have received as part of this distribution. The terms
 * are also available at https://curl.se/docs/copyright.html.
 *
 * You may opt to use, copy, modify, merge, publish, distribute and/or sell
 * copies of the Software, and permit persons to whom the Software is
 * furnished to do so, under the terms of the COPYING file.
 *
 * This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
 * KIND, either express or implied.
 *
 * SPDX-License-Identifier: curl
 *
 ***************************************************************************/
#include "curl_setup.h"

/*
 * The result of a pinned public key verification. A backend must map its
 * native result to one of these values before handing it to the policy
 * component. Unknown values are treated as CURL_PIN_VERIFY_UNAVAILABLE.
 */
typedef enum {
  CURL_PIN_VERIFY_OK = 0,
  CURL_PIN_VERIFY_MISMATCH,
  CURL_PIN_VERIFY_EXPIRED,
  CURL_PIN_VERIFY_UNAVAILABLE,
  CURL_PIN_VERIFY_TIMEOUT,
  CURL_PIN_VERIFY_LAST
} Curl_pin_verify_result;

typedef enum {
  CURL_PIN_ALLOW = 0,
  CURL_PIN_REJECT
} Curl_pin_action;

typedef enum {
  CURL_PIN_REJECT_NONE = 0,
  CURL_PIN_REJECT_MISMATCH,
  CURL_PIN_REJECT_EXPIRED,
  CURL_PIN_REJECT_UNAVAILABLE,
  CURL_PIN_REJECT_TIMEOUT,
  CURL_PIN_REJECT_INVALID,
  CURL_PIN_REJECT_LAST
} Curl_pin_reject_reason;

/*
 * Pin validity and verification deadline. A zero timestamp means that the
 * corresponding check is disabled. All timestamps must use the same clock
 * origin as `now_ms` passed to Curl_pin_fail_handle().
 */
struct Curl_pin_policy {
  curl_off_t not_before_ms;
  curl_off_t expires_at_ms;
  curl_off_t deadline_ms;
};

struct Curl_pin_decision {
  Curl_pin_action action;
  Curl_pin_reject_reason reason;
  CURLcode result;
};

/*
 * Fixed-size observability state. It deliberately contains no host, pin or
 * certificate data, so its size does not depend on request volume or the
 * number of distinct peers. Counters saturate instead of wrapping.
 */
struct Curl_pin_fail_stats {
  uint32_t checks;
  uint32_t allowed;
  uint32_t rejected;
  uint32_t reasons[CURL_PIN_REJECT_LAST];
};

/* The component state is statically bounded to this many bytes. */
#define CURL_PIN_FAIL_STATE_BYTES 128

/*
 * Apply the fail-closed pinning policy.
 *
 * The function never performs I/O or allocates memory. A decision is written
 * for every call where `decision` is non-NULL. If `decision` is NULL the
 * function still rejects, but only the aggregate counters can observe it.
 *
 * Only CURL_PIN_VERIFY_OK can result in CURL_PIN_ALLOW, and only when the pin
 * is inside its validity window and before the verification deadline.
 */
Curl_pin_action Curl_pin_fail_handle(Curl_pin_verify_result verify_result,
                                     const struct Curl_pin_policy *policy,
                                     curl_off_t now_ms,
                                     struct Curl_pin_decision *decision);

/* Map a backend CURLcode to the policy input without losing timeouts. */
Curl_pin_verify_result Curl_pin_fail_from_code(CURLcode result);

/* Return a stable name for logs, metrics and test diagnostics. */
const char *Curl_pin_fail_reason_name(Curl_pin_reject_reason reason);

/* Copy a consistent snapshot of the bounded counters. NULL is ignored. */
void Curl_pin_fail_get_stats(struct Curl_pin_fail_stats *stats);

/* Record one rejected check without building a full decision. */
void Curl_pin_fail_note_reject(Curl_pin_reject_reason reason);

/* Size of the complete, statically allocated component state. */
size_t Curl_pin_fail_state_size(void);

#endif /* HEADER_CURL_PIN_FAIL_H */
