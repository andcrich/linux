// SPDX-License-Identifier: GPL-2.0
#include <crypto/internal/sig.h>
#include <crypto/lms.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/string.h>

struct hss_lms_ctx {
	u8 key[HSS_LMS_PUBLIC_KEY_SIZE];
	bool key_set;
};

static int crypto_hss_lms_set_pub_key(struct crypto_sig *tfm, const void *key,
				      unsigned int key_len)
{
	struct hss_lms_ctx *ctx = crypto_sig_ctx(tfm);
	int ret;

	ctx->key_set = false;
	ret = hss_lms_validate_key(key, key_len);
	if (ret)
		return ret;

	memcpy(ctx->key, key, key_len);
	ctx->key_set = true;
	return 0;
}

static int crypto_hss_lms_verify(struct crypto_sig *tfm, const void *sig,
				 unsigned int sig_len, const void *message,
				 unsigned int message_len)
{
	const struct hss_lms_ctx *ctx = crypto_sig_ctx(tfm);

	if (!ctx->key_set)
		return -EINVAL;

	return hss_lms_verify(ctx->key, sizeof(ctx->key), sig, sig_len,
			      message, message_len);
}

static unsigned int crypto_hss_lms_key_size(struct crypto_sig *tfm)
{
	return HSS_LMS_PUBLIC_KEY_SIZE * 8;
}

static unsigned int crypto_hss_lms_max_size(struct crypto_sig *tfm)
{
	return HSS_LMS_SIGNATURE_MAX_SIZE;
}

static unsigned int crypto_hss_lms_digest_size(struct crypto_sig *tfm)
{
	/* HSS/LMS consumes the original message. */
	return UINT_MAX;
}

static struct sig_alg hss_lms_alg = {
	.verify			= crypto_hss_lms_verify,
	.set_pub_key		= crypto_hss_lms_set_pub_key,
	.key_size		= crypto_hss_lms_key_size,
	.max_size		= crypto_hss_lms_max_size,
	.digest_size		= crypto_hss_lms_digest_size,
	.base.cra_name		= "hss-lms",
	.base.cra_driver_name	= "hss-lms-lib",
	.base.cra_ctxsize	= sizeof(struct hss_lms_ctx),
	.base.cra_module	= THIS_MODULE,
	.base.cra_priority	= 100,
};

static int __init crypto_hss_lms_init(void)
{
	return crypto_register_sig(&hss_lms_alg);
}

static void __exit crypto_hss_lms_exit(void)
{
	crypto_unregister_sig(&hss_lms_alg);
}

module_init(crypto_hss_lms_init);
module_exit(crypto_hss_lms_exit);

MODULE_DESCRIPTION("Verify-only HSS/LMS Crypto API support");
MODULE_LICENSE("GPL");
MODULE_ALIAS_CRYPTO("hss-lms");
