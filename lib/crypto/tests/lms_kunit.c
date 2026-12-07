// SPDX-License-Identifier: GPL-2.0
#include <crypto/lms.h>
#include <kunit/test.h>
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/verification.h>

#include "lms-testvecs.h"

static void lms_test_rfc9858(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, 0,
		hss_lms_verify(rfc_key, sizeof(rfc_key), rfc_sig, sizeof(rfc_sig),
			       rfc_message, sizeof(rfc_message)));
}

static void lms_test_invalid(struct kunit *test)
{
	u8 *bad_sig = kunit_kmalloc(test, sizeof(rfc_sig), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, bad_sig);
	KUNIT_EXPECT_EQ(test, -EBADMSG,
		hss_lms_verify(rfc_key, sizeof(rfc_key) - 1, rfc_sig,
			       sizeof(rfc_sig), rfc_message, sizeof(rfc_message)));
	KUNIT_EXPECT_EQ(test, -EBADMSG,
		hss_lms_verify(rfc_key, sizeof(rfc_key), rfc_sig, sizeof(rfc_sig) - 1,
			       rfc_message, sizeof(rfc_message)));
	memcpy(bad_sig, rfc_sig, sizeof(rfc_sig));
	bad_sig[7] = 32;	/* First leaf outside an H5 tree. */
	KUNIT_EXPECT_EQ(test, -EBADMSG,
		hss_lms_verify(rfc_key, sizeof(rfc_key), bad_sig, sizeof(rfc_sig),
			       rfc_message, sizeof(rfc_message)));
	memcpy(bad_sig, rfc_sig, sizeof(rfc_sig));
	bad_sig[sizeof(rfc_sig) - 1] ^= 1;
	KUNIT_EXPECT_EQ(test, -EKEYREJECTED,
		hss_lms_verify(rfc_key, sizeof(rfc_key), bad_sig, sizeof(rfc_sig),
			       rfc_message, sizeof(rfc_message)));
}

static void lms_test_put_keyring(void *keyring)
{
	key_put(keyring);
}

static void lms_test_pkcs7(struct kunit *test, const u8 *der, size_t der_len,
			   const u8 *signature, size_t signature_len,
			   u8 digest_oid, u8 wrong_digest_oid)
{
	static const u8 digest_oid_prefix[] = {
		0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
	};
	u8 changed_message[sizeof(cms_message)];
	unsigned int matches = 0;
	struct key *keyring;
	u8 *bad_signature;
	key_ref_t cert;
	size_t i;

	keyring = keyring_alloc(".lms-test", GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
				current_cred(), KEY_POS_ALL, KEY_ALLOC_NOT_IN_QUOTA,
				NULL, NULL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, keyring);
	KUNIT_ASSERT_EQ(test, 0,
			kunit_add_action_or_reset(test, lms_test_put_keyring, keyring));

	KUNIT_EXPECT_EQ(test, -ENOKEY,
		verify_pkcs7_signature(cms_message, sizeof(cms_message),
				       signature, signature_len,
				       keyring, VERIFYING_UNSPECIFIED_SIGNATURE,
				       NULL, NULL));

	cert = key_create_or_update(make_key_ref(keyring, true), "asymmetric",
				    NULL, der, der_len,
				    KEY_POS_ALL, KEY_ALLOC_NOT_IN_QUOTA);
	KUNIT_ASSERT_EQ(test, 0, PTR_ERR_OR_ZERO(cert));
	key_ref_put(cert);

	KUNIT_EXPECT_EQ(test, 0,
		verify_pkcs7_signature(cms_message, sizeof(cms_message),
				       signature, signature_len,
				       keyring, VERIFYING_UNSPECIFIED_SIGNATURE,
				       NULL, NULL));
	memcpy(changed_message, cms_message, sizeof(changed_message));
	changed_message[0] ^= 1;
	KUNIT_EXPECT_EQ(test, -EKEYREJECTED,
		verify_pkcs7_signature(changed_message, sizeof(changed_message),
				       signature, signature_len,
				       keyring, VERIFYING_UNSPECIFIED_SIGNATURE,
				       NULL, NULL));

	bad_signature = kunit_kmalloc(test, signature_len, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, bad_signature);
	memcpy(bad_signature, signature, signature_len);
	for (i = 0; i + sizeof(digest_oid_prefix) < signature_len; i++) {
		if (!memcmp(signature + i, digest_oid_prefix, sizeof(digest_oid_prefix)) &&
		    signature[i + sizeof(digest_oid_prefix)] == digest_oid) {
			bad_signature[i + sizeof(digest_oid_prefix)] = wrong_digest_oid;
			matches++;
		}
	}
	KUNIT_ASSERT_EQ(test, 2, matches);
	KUNIT_EXPECT_EQ(test, -EKEYREJECTED,
		verify_pkcs7_signature(cms_message, sizeof(cms_message),
				       bad_signature, signature_len,
				       keyring, VERIFYING_UNSPECIFIED_SIGNATURE,
				       NULL, NULL));
}

static void lms_test_pkcs7_shake256(struct kunit *test)
{
	lms_test_pkcs7(test, cms_cert, sizeof(cms_cert),
		       cms_signature, sizeof(cms_signature), 0x0c, 0x01);
}

static void lms_test_pkcs7_sha256(struct kunit *test)
{
	lms_test_pkcs7(test, cms_sha256_cert, sizeof(cms_sha256_cert),
		       cms_sha256_signature, sizeof(cms_sha256_signature), 0x01, 0x0c);
}

static struct kunit_case lms_test_cases[] = {
	KUNIT_CASE(lms_test_rfc9858),
	KUNIT_CASE(lms_test_invalid),
	KUNIT_CASE(lms_test_pkcs7_shake256),
	KUNIT_CASE(lms_test_pkcs7_sha256),
	{}
};

static struct kunit_suite lms_test_suite = {
	.name = "hss-lms",
	.test_cases = lms_test_cases,
};

kunit_test_suite(lms_test_suite);

MODULE_LICENSE("GPL");
