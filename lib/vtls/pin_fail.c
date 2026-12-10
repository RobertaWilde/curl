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

#include "vtls/pin_fail.h"

#include <limits.h>

#include "easy_lock.h"

#if defined(_WIN32) || defined(HAVE_THREADS_POSIX) || \
  (defined(HAVE_ATOMIC) && defined(HAVE_STDATOMIC_H))
#define PIN_FAIL_HAS_LOCK 1
#endif

struct pin_fail_state {
  uint32_t checks;
  uint32_t rejected;
  uint32_t reasons[CURL_PIN_REJECT_LAST];
#ifdef PIN_FAIL_HAS_LOCK
  curl_simple_lock lock;
#endif
};

static struct pin_fail_state pin_fail_stats = {
  0, 0, { 0, 0, 0, 0, 0, 0 },
#ifdef PIN_FAIL_HAS_LOCK
  CURL_SIMPLE_LOCK_INIT
#endif
};

#ifdef PIN_FAIL_HAS_LOCK
#define PIN_STATS_LOCK()   curl_simple_lock_lock(&pin_fail_stats.lock)
#define PIN_STATS_UNLOCK() curl_simple_lock_unlock(&pin_fail_stats.lock)
#else
#define PIN_STATS_LOCK()   do { } while(0)
#define PIN_STATS_UNLOCK() do { } while(0)
#endif

static void pin_counter_inc(uint32_t *counter)
{
  if(*counter != UINT_MAX)
    ++*counter;
}

typedef char pin_fail_state_size_check[
  (sizeof(pin_fail_stats) <= CURL_PIN_FAIL_STATE_BYTES) ? 1 : -1];

static void pin_fail_count(Curl_pin_action action,
                           Curl_pin_reject_reason reason)
{
  PIN_STATS_LOCK();
  pin_counter_inc(&pin_fail_stats.checks);
  if(action != CURL_PIN_ALLOW) {
    pin_counter_inc(&pin_fail_stats.rejected);
    if((unsigned int)reason < CURL_PIN_REJECT_LAST)
      pin_counter_inc(&pin_fail_stats.reasons[reason]);
  }
  PIN_STATS_UNLOCK();
}

static void pin_fail_decision(struct Curl_pin_decision *decision,
                              Curl_pin_action action,
                              Curl_pin_reject_reason reason,
                              CURLcode result)
{
  if(decision) {
    decision->action = action;
    decision->reason = reason;
    decision->result = result;
  }
}

/* @unittest 3231 */
Curl_pin_action Curl_pin_fail_handle(Curl_pin_verify_result verify_result,
                                     const struct Curl_pin_policy *policy,
                                     curl_off_t now_ms,
                                     struct Curl_pin_decision *decision)
{
  Curl_pin_action action = CURL_PIN_REJECT;
  Curl_pin_reject_reason reason = CURL_PIN_REJECT_UNAVAILABLE;
  CURLcode result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;

  if(!decision) {
    pin_fail_count(CURL_PIN_REJECT, CURL_PIN_REJECT_INVALID);
    return CURL_PIN_REJECT;
  }

  /*
   * Timestamp checks come before the backend result. An expired pin or a
   * completed deadline is not made acceptable by a successful comparison.
   */
  if(policy) {
    if((policy->not_before_ms > 0 || policy->expires_at_ms > 0 ||
        policy->deadline_ms > 0) && now_ms < 0) {
      reason = CURL_PIN_REJECT_UNAVAILABLE;
      result = CURLE_BAD_FUNCTION_ARGUMENT;
    }
    else if(policy->not_before_ms > 0 && policy->expires_at_ms > 0 &&
            policy->not_before_ms > policy->expires_at_ms) {
      reason = CURL_PIN_REJECT_UNAVAILABLE;
      result = CURLE_BAD_FUNCTION_ARGUMENT;
    }
    else if(policy->deadline_ms > 0 && now_ms >= policy->deadline_ms) {
      reason = CURL_PIN_REJECT_TIMEOUT;
      result = CURLE_OPERATION_TIMEDOUT;
    }
    else if(policy->not_before_ms > 0 && now_ms < policy->not_before_ms) {
      reason = CURL_PIN_REJECT_UNAVAILABLE;
      result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;
    }
    else if(policy->expires_at_ms > 0 && now_ms >= policy->expires_at_ms) {
      reason = CURL_PIN_REJECT_EXPIRED;
      result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;
    }
    else
      reason = CURL_PIN_REJECT_NONE;
  }
  else
    reason = CURL_PIN_REJECT_NONE;

  if(reason == CURL_PIN_REJECT_NONE) {
    switch(verify_result) {
    case CURL_PIN_VERIFY_OK:
      action = CURL_PIN_ALLOW;
      result = CURLE_OK;
      break;
    case CURL_PIN_VERIFY_MISMATCH:
      reason = CURL_PIN_REJECT_MISMATCH;
      result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;
      break;
    case CURL_PIN_VERIFY_EXPIRED:
      reason = CURL_PIN_REJECT_EXPIRED;
      result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;
      break;
    case CURL_PIN_VERIFY_TIMEOUT:
      reason = CURL_PIN_REJECT_TIMEOUT;
      result = CURLE_OPERATION_TIMEDOUT;
      break;
    case CURL_PIN_VERIFY_UNAVAILABLE:
    default:
      reason = CURL_PIN_REJECT_UNAVAILABLE;
      result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;
      break;
    }
  }

  pin_fail_decision(decision, action, reason, result);
  pin_fail_count(action, reason);
  return action;
}

Curl_pin_verify_result Curl_pin_fail_from_code(CURLcode result)
{
  switch(result) {
  case CURLE_OK:
    return CURL_PIN_VERIFY_OK;
  case CURLE_OPERATION_TIMEDOUT:
    return CURL_PIN_VERIFY_TIMEOUT;
  case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
    return CURL_PIN_VERIFY_MISMATCH;
  default:
    return CURL_PIN_VERIFY_UNAVAILABLE;
  }
}

const char *Curl_pin_fail_reason_name(Curl_pin_reject_reason reason)
{
  switch(reason) {
  case CURL_PIN_REJECT_NONE:
    return "none";
  case CURL_PIN_REJECT_MISMATCH:
    return "mismatch";
  case CURL_PIN_REJECT_EXPIRED:
    return "expired";
  case CURL_PIN_REJECT_UNAVAILABLE:
    return "unavailable";
  case CURL_PIN_REJECT_TIMEOUT:
    return "timeout";
  case CURL_PIN_REJECT_INVALID:
    return "invalid";
  default:
    return "unknown";
  }
}

/* @unittest 3231 */
void Curl_pin_fail_get_stats(struct Curl_pin_fail_stats *stats)
{
  size_t i;

  if(!stats)
    return;

  PIN_STATS_LOCK();
  stats->checks = pin_fail_stats.checks;
  stats->rejected = pin_fail_stats.rejected;
  stats->allowed = pin_fail_stats.checks - pin_fail_stats.rejected;
  for(i = 0; i < CURL_PIN_REJECT_LAST; ++i)
    stats->reasons[i] = pin_fail_stats.reasons[i];
  PIN_STATS_UNLOCK();
}

void Curl_pin_fail_note_reject(Curl_pin_reject_reason reason)
{
  if(reason == CURL_PIN_REJECT_NONE ||
     (unsigned int)reason >= CURL_PIN_REJECT_LAST)
    reason = CURL_PIN_REJECT_INVALID;
  pin_fail_count(CURL_PIN_REJECT, reason);
}

/* @unittest 3231 */
size_t Curl_pin_fail_state_size(void)
{
  return sizeof(pin_fail_stats);
}
