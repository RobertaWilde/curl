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
#include "unitcheck.h"

#include "vtls/pin_fail.h"
#include "vtls/vtls.h"

#ifdef HAVE_THREADS_POSIX
#include <pthread.h>
#endif

#define T3231_THREADS 8
#define T3231_LOOPS   500

static void t3231_expect(Curl_pin_verify_result verify,
                         const struct Curl_pin_policy *policy,
                         curl_off_t now_ms,
                         Curl_pin_action action,
                         Curl_pin_reject_reason reason,
                         CURLcode result)
{
  struct Curl_pin_decision decision;

  memset(&decision, 0, sizeof(decision));
  fail_unless(Curl_pin_fail_handle(verify, policy, now_ms, &decision) ==
              action, "unexpected pinning action");
  fail_unless(decision.action == action, "decision action mismatch");
  fail_unless(decision.reason == reason, "decision reason mismatch");
  fail_unless(decision.result == result, "decision result mismatch");
}

static void t3231_test_policy(void)
{
  struct Curl_pin_policy policy;

  t3231_expect(CURL_PIN_VERIFY_OK, NULL, 0, CURL_PIN_ALLOW,
               CURL_PIN_REJECT_NONE, CURLE_OK);
  t3231_expect(CURL_PIN_VERIFY_MISMATCH, NULL, 0, CURL_PIN_REJECT,
               CURL_PIN_REJECT_MISMATCH,
               CURLE_SSL_PINNEDPUBKEYNOTMATCH);
  t3231_expect(CURL_PIN_VERIFY_EXPIRED, NULL, 0, CURL_PIN_REJECT,
               CURL_PIN_REJECT_EXPIRED,
               CURLE_SSL_PINNEDPUBKEYNOTMATCH);
  t3231_expect(CURL_PIN_VERIFY_UNAVAILABLE, NULL, 0, CURL_PIN_REJECT,
               CURL_PIN_REJECT_UNAVAILABLE,
               CURLE_SSL_PINNEDPUBKEYNOTMATCH);
  t3231_expect(CURL_PIN_VERIFY_TIMEOUT, NULL, 0, CURL_PIN_REJECT,
               CURL_PIN_REJECT_TIMEOUT, CURLE_OPERATION_TIMEDOUT);
  t3231_expect((Curl_pin_verify_result)99, NULL, 0, CURL_PIN_REJECT,
               CURL_PIN_REJECT_UNAVAILABLE,
               CURLE_SSL_PINNEDPUBKEYNOTMATCH);

  memset(&policy, 0, sizeof(policy));
  policy.not_before_ms = 100;
  policy.expires_at_ms = 200;

  t3231_expect(CURL_PIN_VERIFY_OK, &policy, 99, CURL_PIN_REJECT,
               CURL_PIN_REJECT_UNAVAILABLE,
               CURLE_SSL_PINNEDPUBKEYNOTMATCH);
  t3231_expect(CURL_PIN_VERIFY_OK, &policy, 100, CURL_PIN_ALLOW,
               CURL_PIN_REJECT_NONE, CURLE_OK);
  t3231_expect(CURL_PIN_VERIFY_OK, &policy, 199, CURL_PIN_ALLOW,
               CURL_PIN_REJECT_NONE, CURLE_OK);
  t3231_expect(CURL_PIN_VERIFY_OK, &policy, 200, CURL_PIN_REJECT,
               CURL_PIN_REJECT_EXPIRED,
               CURLE_SSL_PINNEDPUBKEYNOTMATCH);

  policy.deadline_ms = 150;
  t3231_expect(CURL_PIN_VERIFY_OK, &policy, 150, CURL_PIN_REJECT,
               CURL_PIN_REJECT_TIMEOUT, CURLE_OPERATION_TIMEDOUT);

  policy.not_before_ms = 300;
  policy.expires_at_ms = 200;
  policy.deadline_ms = 0;
  t3231_expect(CURL_PIN_VERIFY_OK, &policy, 250, CURL_PIN_REJECT,
               CURL_PIN_REJECT_UNAVAILABLE, CURLE_BAD_FUNCTION_ARGUMENT);

  policy.not_before_ms = 0;
  policy.expires_at_ms = 200;
  t3231_expect(CURL_PIN_VERIFY_OK, &policy, -1, CURL_PIN_REJECT,
               CURL_PIN_REJECT_UNAVAILABLE, CURLE_BAD_FUNCTION_ARGUMENT);
}

static void t3231_test_raw_entry(void)
{
  const char *pin =
    "sha256//LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";
  const unsigned char key[] = "hello";
  struct Curl_pin_policy policy;
  struct Curl_pin_decision decision;

  fail_unless(Curl_pin_peer_pubkey(NULL, NULL, key, sizeof(key) - 1) ==
              CURLE_OK, "disabled pinning must pass");
  fail_unless(Curl_pin_peer_pubkey(NULL, pin, key, sizeof(key) - 1) ==
              CURLE_OK, "matching pin must pass");
  fail_unless(Curl_pin_peer_pubkey(NULL, pin, (const unsigned char *)"bye", 3)
              == CURLE_SSL_PINNEDPUBKEYNOTMATCH,
              "different key must be rejected");

  memset(&policy, 0, sizeof(policy));
  policy.expires_at_ms = 10;
  memset(&decision, 0, sizeof(decision));
  fail_unless(Curl_pin_peer_pubkey_ex(NULL, pin, key, sizeof(key) - 1,
                                      &policy, 10, &decision) ==
              CURLE_SSL_PINNEDPUBKEYNOTMATCH,
              "expired pin must be rejected");
  fail_unless(decision.action == CURL_PIN_REJECT &&
              decision.reason == CURL_PIN_REJECT_EXPIRED,
              "expired pin decision mismatch");

  memset(&policy, 0, sizeof(policy));
  memset(&decision, 0, sizeof(decision));
  fail_unless(Curl_pin_peer_pubkey_ex(NULL, "/nonexistent/pin/file",
                                      key, sizeof(key) - 1,
                                      &policy, 0, &decision) ==
              CURLE_SSL_PINNEDPUBKEYNOTMATCH,
              "unreadable pin must be rejected");
  fail_unless(decision.action == CURL_PIN_REJECT &&
              decision.reason == CURL_PIN_REJECT_UNAVAILABLE,
              "unreadable pin reason mismatch");
}

struct t3231_ctx {
  unsigned int errors;
};

static void *t3231_thread(void *ptr)
{
  struct t3231_ctx *ctx = (struct t3231_ctx *)ptr;
  int i;

  for(i = 0; i < T3231_LOOPS; ++i) {
    struct Curl_pin_decision decision;
    Curl_pin_verify_result verify;
    Curl_pin_action expected;

    switch(i % 4) {
    case 0:
      verify = CURL_PIN_VERIFY_OK;
      expected = CURL_PIN_ALLOW;
      break;
    case 1:
      verify = CURL_PIN_VERIFY_MISMATCH;
      expected = CURL_PIN_REJECT;
      break;
    case 2:
      verify = CURL_PIN_VERIFY_EXPIRED;
      expected = CURL_PIN_REJECT;
      break;
    default:
      verify = CURL_PIN_VERIFY_UNAVAILABLE;
      expected = CURL_PIN_REJECT;
      break;
    }

    if(Curl_pin_fail_handle(verify, NULL, 0, &decision) != expected ||
       decision.action != expected)
      ++ctx->errors;
  }

  return NULL;
}

static void t3231_test_concurrent(void)
{
  struct Curl_pin_fail_stats before;
  struct Curl_pin_fail_stats after;
  struct t3231_ctx ctx[T3231_THREADS];
  uint32_t expected;
  size_t i;

  memset(ctx, 0, sizeof(ctx));
  Curl_pin_fail_get_stats(&before);

#ifdef HAVE_THREADS_POSIX
  {
    pthread_t thread[T3231_THREADS];
    for(i = 0; i < CURL_ARRAYSIZE(thread); ++i)
      if(pthread_create(&thread[i], NULL, t3231_thread, &ctx[i])) {
        t3231_thread(&ctx[i]);
        thread[i] = (pthread_t)0;
      }
    for(i = 0; i < CURL_ARRAYSIZE(thread); ++i) {
      if(thread[i])
        pthread_join(thread[i], NULL);
    }
  }
#else
  for(i = 0; i < CURL_ARRAYSIZE(ctx); ++i)
    t3231_thread(&ctx[i]);
#endif

  Curl_pin_fail_get_stats(&after);
  for(i = 0; i < CURL_ARRAYSIZE(ctx); ++i)
    fail_unless(!ctx[i].errors, "concurrent decision mismatch");

  expected = (uint32_t)(T3231_THREADS * T3231_LOOPS);
  fail_unless(after.checks - before.checks == expected,
              "not all concurrent checks were counted");
  fail_unless(after.allowed - before.allowed == expected / 4,
              "allow counter mismatch");
  fail_unless(after.rejected - before.rejected == (expected * 3) / 4,
              "reject counter mismatch");
}

static void t3231_test_bounds(void)
{
  struct Curl_pin_fail_stats before;
  struct Curl_pin_fail_stats after;
  struct Curl_pin_decision decision;
  unsigned int i;

  Curl_pin_fail_get_stats(&before);
  fail_unless(Curl_pin_fail_handle(CURL_PIN_VERIFY_OK, NULL, 0, NULL) ==
              CURL_PIN_REJECT, "missing decision must reject");
  Curl_pin_fail_get_stats(&after);
  fail_unless(after.reasons[CURL_PIN_REJECT_INVALID] -
              before.reasons[CURL_PIN_REJECT_INVALID] == 1,
              "invalid decision was not observable");

  memset(&decision, 0, sizeof(decision));
  fail_unless(Curl_pin_fail_handle(CURL_PIN_VERIFY_OK, NULL, 0,
                                   &decision) == CURL_PIN_ALLOW,
              "bounded state call failed");

  for(i = 0; i < 256; ++i) {
    if(i == (unsigned int)CURL_PIN_VERIFY_OK)
      continue;
    memset(&decision, 0, sizeof(decision));
    fail_unless(Curl_pin_fail_handle((Curl_pin_verify_result)i, NULL, 0,
                                     &decision) == CURL_PIN_REJECT,
                "unknown verification result must reject");
  }

  fail_unless(Curl_pin_fail_state_size() <= CURL_PIN_FAIL_STATE_BYTES,
              "component state exceeds the hard limit");
}

static CURLcode test_unit3231(const char *arg)
{
  UNITTEST_BEGIN_SIMPLE

  t3231_test_policy();
  t3231_test_raw_entry();
  t3231_test_concurrent();
  t3231_test_bounds();

  UNITTEST_END_SIMPLE
}
