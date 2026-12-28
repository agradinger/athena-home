/*
 * User management on the light (lamp_um.h) and the shared formats (shared/components/um_format, pw_lock) against
 * app/test/vectors/um-v1.json (node:crypto generator, TEST keys and TEST passwords only): token, directory,
 * certificate and k_dir_box layouts and their signed bytes (also tampered, wrong kid, lower seq), the plaintext rules,
 * the HKDF and MAC inputs of the boxes, the route MAC and session.token, the token check, the time floor cases, the
 * role mapping, the password lookup with the failure lock and web sessions with user id and gen. Signatures, ECDH,
 * HKDF and GCM themselves are checked by the node test of the vectors and on the device (lamp_crypto).
 */
#include <string.h>

#include "unity.h"
#include "lamp_auth.h"
#include "lamp_olp1.h"
#include "lamp_um.h"
#include "pw_lock.h"
#include "um_format.h"

/* ---------------------------------------------------------------- vectors (um-v1.json) */

typedef struct {
    char op; /* B boot, R raise, E estimate, S save, V token valid */
    uint32_t v;
    int64_t up;
    bool sntp;
    uint32_t sntp_v;
    uint32_t expect;
    uint32_t stored_after;
} time_step_t;

typedef struct {
    const char *name;
    int n;
    time_step_t steps[6];
} time_case_t;

static const char *V_KID =
    "9abce8d1de545e47";
static const char *V_KID_OTHER =
    "bc2f8d45be24c4ee";
static const char *V_IDK =
    "04ab201a720deda6bc2688aed86e650bcc7dff06792b56095c31b0f2d7ecb87148ecdb85320b508b54c68d9376403ef3"
    "ce66aa3d7c39ce68f3e8e7a6c57976fce6";
static const char *V_GW_ID =
    "a0b1c2d3e4f5";
static const char *V_PKH =
    "e680404407320fdb";
static const char *V_PK_PHONE =
    "044aa4184c98d8a43fd289f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda"
    "52a8b5cd20271bf3d4c5d27010fd1ee00c";
static const char *V_PK_D =
    "04b5a104b6caadfa15a6fb9eb3939237284d404e9d9486b706411457a16f12e84a18bbebd97e525867075442bd530ea4"
    "d29ee7ad873a82a62e804be3c08e34c9d6";
static const char *V_TOKEN =
    "AZq86NHeVF5HsrKysrKysrIAAAAEAWlXCoBpzbGAAQIDBAUGBwgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDLc6w0-WBTWzDJdV9Zbk8rw9kKceUtKRP8O1NpyNaDQ8Sf-p8EMSOKt2"
    "OLWk0EcJ5I9dlVbl508KEm_nkibaeBM";
static const char *V_TOKEN_SIGNED =
    "617468656e612d746f6b656e2d76310a019abce8d1de545e47b2b2b2b2b2b2b2b2000000040169570a8069cdb1800102"
    "030405060708044aa4184c98d8a43fd289f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89"
    "b99c444bdbda52a8b5cd20271bf3d4c5d27010fd1ee00c";
static const char *V_TOKEN_ADMIN =
    "AZq86NHeVF5HoaGhoaGhoaEAAAABA2lXCoBpzbGAERITFBUWFxgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDEE4tA5bkf-Q8MuPBa3XzeH4BVdUBPr9MEpGeSHfmRmWmLuY-9YR5bgj"
    "3i1yI7Voe9iswt6K0CuIsW2WRo1TztM";
static const char *V_TOKEN_OLD_GEN =
    "AZq86NHeVF5HsrKysrKysrIAAAADAWlXCoBpzbGAISIjJCUmJygESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDEweRXS5wP7MwJnhXLYIGRZh79faSIfAECcaZzp40pQkA9APjRPo3ZPG"
    "6T693inSGe3jfcmpCLnAq9B1v--5QDQ";
static const char *V_TOKEN_OLDER_PW =
    "AZq86NHeVF5HsrKysrKysrIAAAACAWlXCoBpzbGAMTIzNDU2NzgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDGXVtBPIA2g7yOGWqLqLrU-_hFV5xdmmuoozQ9lKHv1yPMFJpOAHgkUZ"
    "kV4zAARyQFFj8wGmy1x5jP711-9BWpQ";
static const char *V_TOKEN_WRONG_KID =
    "AbwvjUW-JMTusrKysrKysrIAAAAEAWlXCoBpzbGAAQIDBAUGBwgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDDxAhYJ_Rb9Cp_DM7uDg_E-OwNSKSQhimpqeKLqcSiCGNohxklsDuq9q"
    "J5VcfPrET-y0CQmDhkD3QuZ66uiAwbA";
static const char *V_TOKEN_TAMPERED =
    "AZq86NHeVF5HsrKysrKysrIAAAAFAWlXCoBpzbGAAQIDBAUGBwgESqQYTJjYpD_SifZjFVFEEXSwMctuB50qLCigPN28vI9Q"
    "ID6UZmUE7Im5nERL29pSqLXNICcb89TF0nAQ_R7gDLc6w0-WBTWzDJdV9Zbk8rw9kKceUtKRP8O1NpyNaDQ8Sf-p8EMSOKt2"
    "OLWk0EcJ5I9dlVbl508KEm_nkibaeBM";
static const char *V_TOKEN_TAMPERED_SIGNED =
    "617468656e612d746f6b656e2d76310a019abce8d1de545e47b2b2b2b2b2b2b2b2000000050169570a8069cdb1800102"
    "030405060708044aa4184c98d8a43fd289f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89"
    "b99c444bdbda52a8b5cd20271bf3d4c5d27010fd1ee00c";
static const char *V_TOKEN_BAD_0 =
    "019abce8d1de545e47b2b2b2b2b2b2b2b2000000040269570a8069cdb1800102030405060708044aa4184c98d8a43fd2"
    "89f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda52a8b5cd20271bf3d4c5"
    "d27010fd1ee00c";
static const char *V_TOKEN_BAD_1 =
    "019abce8d1de545e47b2b2b2b2b2b2b2b2000000040069570a8069cdb1800102030405060708044aa4184c98d8a43fd2"
    "89f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda52a8b5cd20271bf3d4c5"
    "d27010fd1ee00c";
static const char *V_TOKEN_BAD_2 =
    "019abce8d1de545e47b2b2b2b2b2b2b2b2000000040169570a8069570a800102030405060708044aa4184c98d8a43fd2"
    "89f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda52a8b5cd20271bf3d4c5"
    "d27010fd1ee00c";
static const char *V_TOKEN_BAD_3 =
    "019abce8d1de545e47b2b2b2b2b2b2b2b2000000040169570a8069cdb1810102030405060708044aa4184c98d8a43fd2"
    "89f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda52a8b5cd20271bf3d4c5"
    "d27010fd1ee00c";
static const char *V_TOKEN_BAD_4 =
    "029abce8d1de545e47b2b2b2b2b2b2b2b2000000040169570a8069cdb1800102030405060708044aa4184c98d8a43fd2"
    "89f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda52a8b5cd20271bf3d4c5"
    "d27010fd1ee00c";
static const char *V_TOKEN_BAD_5 =
    "019abce8d1de545e47b2b2b2b2b2b2b2b2000000040169570a8069cdb1800102030405060708024aa4184c98d8a43fd2"
    "89f6631551441174b031cb6e079d2a2c28a03cddbcbc8f50203e94666504ec89b99c444bdbda52a8b5cd20271bf3d4c5"
    "d27010fd1ee00c";
static const char *V_DIR =
    "AZq86NHeVF5HAAAABWlYXABaF8D_7gEjRWeJq83vASNFAAAD6KGio6SlpqeoqaqrrACn7f5TSlxQnlK4tljrWvBnq1nXXZbg"
    "qyp9i0gVTUa9KYqIO-cuSAjh_1qfENy9BUAW3y7FX-uyze4AJh6rgFIn5rXo4e0LaH5bav-_FmInNG1x27LpinkSctjwmWAy"
    "Y9e-kH6XW8zAlojmpBlJSKkYIHb4jkXluK9fiRWLW-0ww7JQ54sAWCO2jEJIEJ18fLrsTarEsIK0AXe6NpzFRxlFfjGsW7Mm"
    "KsiZS1mbJSR36ObAKXRbJ3W82U69uf3zq-1MhCtHCQ_-ECHeapCIZ-BcWySWhCzLLo8pYB4yCm1hYP4H1-qU3H4C";
static const char *V_DIR_HEADER =
    "019abce8d1de545e470000000569585c005a17c0ffee0123456789abcdef012345000003e8a1a2a3a4a5a6a7a8a9aaab"
    "ac00a7";
static const char *V_DIR_PLAIN =
    "03a1a1a1a1a1a1a1a10000000103ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32b2b2"
    "b2b2b2b2b2b20000000401dc6136d9d542e3ed91a71c94b7abe5a5526381c9f511f2cb9a5b42f701e7eb4ec3c3c3c3c3"
    "c3c3c30000000201e332e2c060b17977af12df18d25778193a6f64931c4c38a99dc0e1060f54d67c01a0b1c2d3e4f5e6"
    "80404407320fdb";
static const char *V_DIR_CT =
    "edfe534a5c509e52b8b658eb5af067ab59d75d96e0ab2a7d8b48154d46bd298a883be72e4808e1ff5a9f10dcbd054016"
    "df2ec55febb2cdee00261eab805227e6b5e8e1ed0b687e5b6affbf166227346d71dbb2e98a791272d8f099603263d7be"
    "907e975bccc09688e6a4194948a9182076f88e45e5b8af5f89158b5bed30c3b250e78b005823b68c4248109d7c7cbaec"
    "4daac4b082b40177ba369cc54719457e31ac5bb3262ac8";
static const char *V_DIR_SIGNED =
    "617468656e612d6469722d76310a019abce8d1de545e470000000569585c005a17c0ffee0123456789abcdef01234500"
    "0003e8a1a2a3a4a5a6a7a8a9aaabac00a7edfe534a5c509e52b8b658eb5af067ab59d75d96e0ab2a7d8b48154d46bd29"
    "8a883be72e4808e1ff5a9f10dcbd054016df2ec55febb2cdee00261eab805227e6b5e8e1ed0b687e5b6affbf16622734"
    "6d71dbb2e98a791272d8f099603263d7be907e975bccc09688e6a4194948a9182076f88e45e5b8af5f89158b5bed30c3"
    "b250e78b005823b68c4248109d7c7cbaec4daac4b082b40177ba369cc54719457e31ac5bb3262ac8";
static const char *V_DIR_SIG =
    "994b599b252477e8e6c029745b2775bcd94ebdb9fdf3abed4c842b47090ffe1021de6a908867e05c5b2496842ccb2e8f"
    "29601e320a6d6160fe07d7ea94dc7e02";
static const char *V_DIR_LOWER =
    "AZq86NHeVF5HAAAABGlXCoBaF8D_7gEjRWeJq83vASNFAAAD6LGys7S1tre4ubq7vACnoq1xF4E1_GltXFEm1DkA9D8g_5Lu"
    "QLevkxaOlG4uPFcdfQ2xujMOnHiFpsv7RKOUu3PNK1tAGnMenCeB-ls5dyG0jA1Hxv_EYdKjK5Enrg6X7wJWVJh_f_Q6UVqc"
    "uCEW15lDd1J5KfWkEcMpiiXnU7QhfjJZxr7NmbKMTZ88exRZKpQYknRRzyC5eHDHH_Oriwzf8UrOeZFA5NoSgNjJxZ5lrqbi"
    "6XhSbOON4og0QQkcDGKmJja2kIcBydyRpUuHFOc8Lq53g1BNvD7bqhksuoQMcLuEslaylByhXkanC8G2scKGA6a8";
static const char *V_DIR_WRONG_KID =
    "AbwvjUW-JMTuAAAACWlYXABaF8D_7gEjRWeJq83vASNFAAAD6KGio6SlpqeoqaqrrACn7f5TSlxQnlK4tljrWvBnq1nXXZbg"
    "qyp9i0gVTUa9KYqIO-cuSAjh_1qfENy9BUAW3y7FX-uyze4AJh6rgFIn5rXo4e0LaH5bav-_FmInNG1x27LpinkSctjwmWAy"
    "Y9e-kH6XW8zAlojmpBlJSKkYIHb4jkXluK9fiRWLW-0ww7JQ54sAWCO2jEJIEJ18fLrsTarEsIK0AdxcE_EKJlSEqBoTw8-7"
    "WxEnClbLVm6_xb4LxtcigDIZHdl7bxng02BzhU2xj3PWSqrF02CF4mHjyZBjI8FGJrrIG4aGT1rEbXQ9LQ1VqyuH";
static const char *V_DIR_TAMPERED =
    "AZq86NHeVF5HAAAABWlYXABaF8D_7gEjRWeJq83vASNFAAAD6KGio6SlpqeoqaqrrACn7f5TSlxRnlK4tljrWvBnq1nXXZbg"
    "qyp9i0gVTUa9KYqIO-cuSAjh_1qfENy9BUAW3y7FX-uyze4AJh6rgFIn5rXo4e0LaH5bav-_FmInNG1x27LpinkSctjwmWAy"
    "Y9e-kH6XW8zAlojmpBlJSKkYIHb4jkXluK9fiRWLW-0ww7JQ54sAWCO2jEJIEJ18fLrsTarEsIK0AXe6NpzFRxlFfjGsW7Mm"
    "KsiZS1mbJSR36ObAKXRbJ3W82U69uf3zq-1MhCtHCQ_-ECHeapCIZ-BcWySWhCzLLo8pYB4yCm1hYP4H1-qU3H4C";
static const char *V_DIR_TAMPERED_SIGNED =
    "617468656e612d6469722d76310a019abce8d1de545e470000000569585c005a17c0ffee0123456789abcdef01234500"
    "0003e8a1a2a3a4a5a6a7a8a9aaabac00a7edfe534a5c519e52b8b658eb5af067ab59d75d96e0ab2a7d8b48154d46bd29"
    "8a883be72e4808e1ff5a9f10dcbd054016df2ec55febb2cdee00261eab805227e6b5e8e1ed0b687e5b6affbf16622734"
    "6d71dbb2e98a791272d8f099603263d7be907e975bccc09688e6a4194948a9182076f88e45e5b8af5f89158b5bed30c3"
    "b250e78b005823b68c4248109d7c7cbaec4daac4b082b40177ba369cc54719457e31ac5bb3262ac8";
static const char *V_DIR_MAX =
    "AZq86NHeVF5HAAAABmlYXABaF8D_7gEjRWeJq83vASNFAAAD6MHCw8TFxsfIycrLzAHqnwKYRCJyvDYcS6mTb9-X5WsT-7GZ"
    "b_JbUFpwAZLY4wetwtsPtfDu6CZhVYs6xDb2PtDL_NiQa3Tirj_7z6N7VEdgm1nIikusqF1IWpupy5sCj-GTyPTBm8kFTsfo"
    "w3F5-UwsLvOnocPuc2Tu7qm91O7d5Vp7vJNVPRNDYjhFpk7oQonJK_1Y18gFyw45FYpD1rnJSiqCClUeHpq8Sx5sT-7149ma"
    "BMiZO5nTjgsGNn4xuHpK5chtlMBBZdnWJZnI75pVdrd2FyqrEh4b7tRPoDOetB1X7QjurSdJa0zpgfVmShg446ooSWCdWMce"
    "YxaO92PsAUtUHIAyIec1ak6vfmuLzxGK0_bpPp3359BnaFSg88slz4rF_7S98UNJE3zfA1bX8qDsjF4zbRFBDZZ63XtEjWIV"
    "cUjAnBrdmNR5I_Z3QbWTBy_cXJuan1xBzohT_NosBoz97iMCWyKNjOoFVn8ZW6kfb-Mn3jJJ43hkmpEGfYVk86JWyBU0_MvT"
    "W8cHjtfkFiEeTrRsKddbKvTc0Tm4M2GD7kXw29WvdDR18pB49eHd4TeJpQhk9BL_0bjKFi5GGJsOG8UikReFNRVvIIqKFFEf"
    "yHfDmF--xTcJP0jGD0w4HQdJcp4iHw_bhmcNgwhkhdAhK7KS9AzUoOZbRKmRE0oxVrYkfq3rVUjH2n34JTTOMvY22lYBLEdb"
    "FGYeBoJg-jX6sqvvxO2vrG0yLyx-mOudbzoslYw";
static const char *V_DIR_MAX_PLAIN =
    "081010101010101010000000010320202020202020202020202020202020202020202020202020202020202020201111"
    "111111111111000000010121212121212121212121212121212121212121212121212121212121212121211212121212"
    "121212000000010122222222222222222222222222222222222222222222222222222222222222221313131313131313"
    "000000010123232323232323232323232323232323232323232323232323232323232323231414141414141414000000"
    "010124242424242424242424242424242424242424242424242424242424242424241515151515151515000000010125"
    "252525252525252525252525252525252525252525252525252525252525251616161616161616000000010126262626"
    "262626262626262626262626262626262626262626262626262626261717171717171717000000010127272727272727"
    "272727272727272727272727272727272727272727272727270830303030303040404040404040403131313131314141"
    "414141414141323232323232424242424242424233333333333343434343434343433434343434344444444444444444"
    "353535353535454545454545454536363636363646464646464646463737373737374747474747474747";
static const char *V_PLAIN_BAD_0 =
    "0000";
static const char *V_PLAIN_BAD_1 =
    "090101010101010101000000010100000000000000000000000000000000000000000000000000000000000000000202"
    "020202020202000000010100000000000000000000000000000000000000000000000000000000000000000303030303"
    "030303000000010100000000000000000000000000000000000000000000000000000000000000000404040404040404"
    "000000010100000000000000000000000000000000000000000000000000000000000000000505050505050505000000"
    "010100000000000000000000000000000000000000000000000000000000000000000606060606060606000000010100"
    "000000000000000000000000000000000000000000000000000000000000000707070707070707000000010100000000"
    "000000000000000000000000000000000000000000000000000000000808080808080808000000010100000000000000"
    "000000000000000000000000000000000000000000000000000909090909090909000000010100000000000000000000"
    "0000000000000000000000000000000000000000000000";
static const char *V_PLAIN_BAD_2 =
    "02a1a1a1a1a1a1a1a10000000103ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32a1a1"
    "a1a1a1a1a1a10000000103ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f3200";
static const char *V_PLAIN_BAD_3 =
    "01a1a1a1a1a1a1a1a10000000102ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f3200";
static const char *V_PLAIN_BAD_4 =
    "03a1a1a1a1a1a1a1a10000000103ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32b2b2"
    "b2b2b2b2b2b20000000401dc6136d9d542e3ed91a71c94b7abe5a5526381c9f511f2cb9a5b42f701e7eb4ec3c3c3c3c3"
    "c3c3c30000000201e332e2c060b17977af12df18d25778193a6f64931c4c38a99dc0e1060f54d67c01a0b1c2d3e4f5e6"
    "80404407320fdb00";
static const char *V_PLAIN_BAD_5 =
    "03a1a1a1a1a1a1a1a10000000103ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32b2b2"
    "b2b2";
static const char *V_PLAIN_BAD_6 =
    "03a1a1a1a1a1a1a1a10000000103ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32b2b2"
    "b2b2b2b2b2b20000000401dc6136d9d542e3ed91a71c94b7abe5a5526381c9f511f2cb9a5b42f701e7eb4ec3c3c3c3c3"
    "c3c3c30000000201e332e2c060b17977af12df18d25778193a6f64931c4c38a99dc0e1060f54d67c0900000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000";
static const char *V_CERT =
    "AZq86NHeVF5HoLHC0-T1BKsgGnIN7aa8Joiu2G5lC8x9_wZ5K1YJXDGw8tfsuHFI7NuFMgtQi1TGjZN2QD7zzmaqPXw5zmjz"
    "6OemxXl2_OZpVbkAP5wagooHmea20BfHOut2ajGQmOhtlQgudtMW2jcfQjIUSK9H1-aTOkuB8kp3Co0_65PAoYWAT9M63OGQ"
    "bvWSjw";
static const char *V_CERT_SIGNED =
    "617468656e612d6777636572742d76310a019abce8d1de545e47a0b1c2d3e4f504ab201a720deda6bc2688aed86e650b"
    "cc7dff06792b56095c31b0f2d7ecb87148ecdb85320b508b54c68d9376403ef3ce66aa3d7c39ce68f3e8e7a6c57976fc"
    "e66955b900";
static const char *V_CERT_WRONG_KID =
    "AbwvjUW-JMTuoLHC0-T1BKsgGnIN7aa8Joiu2G5lC8x9_wZ5K1YJXDGw8tfsuHFI7NuFMgtQi1TGjZN2QD7zzmaqPXw5zmjz"
    "6OemxXl2_OZpVbkAXtWbTiCF1eNGfELCL82s6kVZejyG0cmDsl4HXrVVKEFKtWR6eBQgPnyOnmDHbY09TmFEJEYY9p9i06Hr"
    "veor1g";
static const char *V_CERT_TAMPERED_SIGNED =
    "617468656e612d6777636572742d76310a019abce8d1de545e47a1b1c2d3e4f504ab201a720deda6bc2688aed86e650b"
    "cc7dff06792b56095c31b0f2d7ecb87148ecdb85320b508b54c68d9376403ef3ce66aa3d7c39ce68f3e8e7a6c57976fc"
    "e66955b900";
static const char *V_CERT_TAMPERED =
    "AZq86NHeVF5HobHC0-T1BKsgGnIN7aa8Joiu2G5lC8x9_wZ5K1YJXDGw8tfsuHFI7NuFMgtQi1TGjZN2QD7zzmaqPXw5zmjz"
    "6OemxXl2_OZpVbkAP5wagooHmea20BfHOut2ajGQmOhtlQgudtMW2jcfQjIUSK9H1-aTOkuB8kp3Co0_65PAoYWAT9M63OGQ"
    "bvWSjw";
static const char *V_KBOX =
    "BBqF_VKCCk-vfUow9-IHTxD3fLJv_iKFOafVkuak9Yw_lq0kaHtKdH9j_kNdGqAc1XHE8-0KvuyN_YTk6ZQSYkDR0tPU1dbX"
    "2Nna29xO64zvuimJHfivD2t9kB4H9xzdTPtTETui8ts5eWz1P2cCdfNyKN9EtbkfdKS69kQ";
static const char *V_KBOX_SALT =
    "041a85fd52820a4faf7d4a30f7e2074f10f77cb26ffe228539a7d592e6a4f58c3f96ad24687b4a747f63fe435d1aa01c"
    "d571c4f3ed0abeec8dfd84e4e99412624004b5a104b6caadfa15a6fb9eb3939237284d404e9d9486b706411457a16f12"
    "e84a18bbebd97e525867075442bd530ea4d29ee7ad873a82a62e804be3c08e34c9d6";
static const char *V_LOGIN_NONCE =
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeef";
static const char *V_LOGIN_PK_E =
    "04a3e62b2ccbcb682372acdf1b96da0bba82f1996908e8fe0a3cfb7005bdb9732347a5c84b6de7052024e84798dd267b"
    "d6e84e3bfe8e47796e5c587c66a36839c5";
static const char *V_LOGIN_SALT =
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeef04a3e62b2ccbcb682372acdf1b96da0bba82f1996908e8fe0a3cfb7005bdb973"
    "2347a5c84b6de7052024e84798dd267bd6e84e3bfe8e47796e5c587c66a36839c504ab201a720deda6bc2688aed86e65"
    "0bcc7dff06792b56095c31b0f2d7ecb87148ecdb85320b508b54c68d9376403ef3ce66aa3d7c39ce68f3e8e7a6c57976"
    "fce6";
static const char *V_CALL_NONCE =
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
static const char *V_CALL_PK_E =
    "0498257a5f85875898cb3164e02aaae8ae99a5155767eff3bac92ba7fd7bbf9539c2fd022b3eaaf5cc311df56c2aa324"
    "271c596f4d3af73521a7b66bd333f78b98";
static const char *V_CALL_Z1 =
    "fc4c892c1f81676ace26eacd7946a7bc2e1dddd135ff75694977b94638ac5c00";
static const char *V_CALL_Z2 =
    "c184d0dba731b411cbfbf2b8af51887e8b70ee3d0c9c00d04305016dae6c2562";
static const char *V_CALL_IKM =
    "fc4c892c1f81676ace26eacd7946a7bc2e1dddd135ff75694977b94638ac5c00c184d0dba731b411cbfbf2b8af51887e"
    "8b70ee3d0c9c00d04305016dae6c2562";
static const char *V_CALL_TOKEN_SHA =
    "1051f7fb00e3932479a36ebb606064ba884f7df9744e6e5e5780e13f0c6934cb";
static const char *V_CALL_SALT =
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf0498257a5f85875898cb3164e02aaae8ae99a5155767eff3bac92ba7fd7bbf95"
    "39c2fd022b3eaaf5cc311df56c2aa324271c596f4d3af73521a7b66bd333f78b9804ab201a720deda6bc2688aed86e65"
    "0bcc7dff06792b56095c31b0f2d7ecb87148ecdb85320b508b54c68d9376403ef3ce66aa3d7c39ce68f3e8e7a6c57976"
    "fce61051f7fb00e3932479a36ebb606064ba884f7df9744e6e5e5780e13f0c6934cb";
static const char *V_ROUTE_DEV =
    "3c84279a1f60";
static const char *V_ROUTE_TOKEN_SHA =
    "bb333c9375646ff364bb18382049293c56004cbef75c2920b217a849f604a217";
static const char *V_ROUTE_IN_BLE =
    "617468656e612d67772d726f7574652d76310a0c33633834323739613166363003626c65bb333c9375646ff364bb1838"
    "2049293c56004cbef75c2920b217a849f604a217";
static const char *V_ROUTE_IN_NONE =
    "617468656e612d67772d726f7574652d76310a0c33633834323739613166363000bb333c9375646ff364bb1838204929"
    "3c56004cbef75c2920b217a849f604a217";
static const char *V_TOK_Z1 =
    "b4f0ba63f77de21a1cf27ad774c38f1aa28157e0f8f8648a0950879bec48033c";
static const char *V_TOK_Z2 =
    "a331e7bb62b8f5c47f12df2cc05e7c4f154df02a1f81c1befd875a908b579425";
static const char *V_TOK_Z3 =
    "5906e6df9ebdf35be3de3c10cc8e71f208c4eaf19bd4936164ceba13676b7108";
static const char *V_TOK_IKM =
    "b4f0ba63f77de21a1cf27ad774c38f1aa28157e0f8f8648a0950879bec48033ca331e7bb62b8f5c47f12df2cc05e7c4f"
    "154df02a1f81c1befd875a908b5794255906e6df9ebdf35be3de3c10cc8e71f208c4eaf19bd4936164ceba13676b7108";
static const char *V_TOK_NP =
    "000102030405060708090a0b0c0d0e0f";
static const char *V_TOK_ND =
    "f0e0d0c0b0a090807060504030201000";
static const char *V_TOK_SHA =
    "1051f7fb00e3932479a36ebb606064ba884f7df9744e6e5e5780e13f0c6934cb";
static const char *V_TOK_SALT =
    "000102030405060708090a0b0c0d0e0ff0e0d0c0b0a0908070605040302010001051f7fb00e3932479a36ebb606064ba"
    "884f7df9744e6e5e5780e13f0c6934cb";
static const char *V_USER0_ID =
    "a1a1a1a1a1a1a1a1";
static const char *V_USER0_VER =
    "ae19c8c356eeb3468bef40d6edeff29e9dd1ae147917b0190c5184c8ee761f32";
static const char *V_USER1_ID =
    "b2b2b2b2b2b2b2b2";
static const char *V_USER1_VER =
    "dc6136d9d542e3ed91a71c94b7abe5a5526381c9f511f2cb9a5b42f701e7eb4e";
static const char *V_USER2_ID =
    "c3c3c3c3c3c3c3c3";
static const char *V_USER2_VER =
    "e332e2c060b17977af12df18d25778193a6f64931c4c38a99dc0e1060f54d67c";
static const char *V_WRONG_VER =
    "b7f7c33421a52d691c7c95d5d69242f8ac786f1bae5672637e6eaf5d438123d6";
static const time_case_t V_TIME[] = {
    { "never set", 3, {
        { 'B', 0u, 0, false, 0, 0, 0 },
        { 'E', 0, 100, false, 0u, 100u, 0 },
        { 'S', 0, 100, false, 0, 0u, 0u } } },
    { "token iat raises, first save at once", 5, {
        { 'B', 0u, 0, false, 0, 0, 0 },
        { 'R', 1767484800u, 50, false, 0, 0, 0 },
        { 'E', 0, 150, false, 0u, 1767484900u, 0 },
        { 'S', 0, 150, false, 0, 1u, 1767484900u },
        { 'S', 0, 160, false, 0, 0u, 1767484900u } } },
    { "after a restart, 6 h step", 5, {
        { 'B', 1767484800u, 0, false, 0, 0, 0 },
        { 'E', 0, 3600, false, 0u, 1767488400u, 0 },
        { 'S', 0, 3600, false, 0, 0u, 1767484800u },
        { 'S', 0, 21599, false, 0, 0u, 1767484800u },
        { 'S', 0, 21600, false, 0, 1u, 1767506400u } } },
    { "lower value ignored", 3, {
        { 'B', 1767484800u, 0, false, 0, 0, 0 },
        { 'R', 1767484700u, 10, false, 0, 0, 0 },
        { 'E', 0, 10, false, 0u, 1767484810u, 0 } } },
    { "value before 2025 ignored", 3, {
        { 'B', 0u, 0, false, 0, 0, 0 },
        { 'R', 1735689599u, 10, false, 0, 0, 0 },
        { 'E', 0, 10, false, 0u, 10u, 0 } } },
    { "SNTP wins while valid", 5, {
        { 'B', 1767484800u, 0, false, 0, 0, 0 },
        { 'E', 0, 5, true, 1767514800u, 1767514800u, 0 },
        { 'R', 1767514800u, 5, false, 0, 0, 0 },
        { 'E', 0, 65, false, 0u, 1767514860u, 0 },
        { 'S', 0, 65, false, 0, 1u, 1767514860u } } },
    { "SNTP behind the floor never winds back", 3, {
        { 'B', 1767484800u, 0, false, 0, 0, 0 },
        { 'E', 0, 5, true, 1767483800u, 1767484805u, 0 },
        { 'E', 0, 5, true, 1767484900u, 1767484900u, 0 } } },
    { "directory issued jumps ahead", 3, {
        { 'B', 1767484800u, 0, false, 0, 0, 0 },
        { 'R', 1770076800u, 100, false, 0, 0, 0 },
        { 'E', 0, 200, false, 0u, 1770076900u, 0 } } },
    { "token validity", 4, {
        { 'B', 1767484800u, 0, false, 0, 0, 0 },
        { 'V', 1767484810u, 10, false, 0, 0u, 0 },
        { 'V', 1767484811u, 10, false, 0, 1u, 0 },
        { 'V', 1767484800u, 0, false, 0, 0u, 0 } } },
};

static const uint32_t V_DIR_SEQ = 5;
static const uint32_t V_DIR_ISSUED = 1767398400u;
static const uint32_t V_TOKEN_IAT = 1767312000u;
static const uint32_t V_TOKEN_EXP = 1775088000u;
static const uint32_t V_ITER = 1000;

/* ---------------------------------------------------------------- helpers */

static size_t hex_to(const char *hex, uint8_t *out, size_t size)
{
    const size_t n = strlen(hex) / 2;
    TEST_ASSERT_TRUE(n <= size);
    TEST_ASSERT_TRUE(olp1_unhex(hex, out, n));
    return n;
}

static size_t b64_to(const char *b64, uint8_t *out, size_t size)
{
    size_t n = 0;
    TEST_ASSERT_TRUE(auth_b64url_decode(b64, strlen(b64), out, size, &n));
    return n;
}

static void expect_hex(const char *hex, const uint8_t *got, size_t len)
{
    static uint8_t want[1024];
    TEST_ASSERT_EQUAL_size_t(strlen(hex) / 2, len);
    hex_to(hex, want, sizeof(want));
    TEST_ASSERT_EQUAL_MEMORY(want, got, len);
}

static um_token_t token_of(const char *b64)
{
    uint8_t raw[UM_TOKEN_LEN + 4];
    um_token_t t;
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_LEN, b64_to(b64, raw, sizeof(raw)));
    TEST_ASSERT_TRUE(um_token_parse(raw, UM_TOKEN_LEN, &t));
    return t;
}

static um_dir_plain_t vector_plain(void)
{
    uint8_t p[UM_DIR_PLAIN_MAX];
    um_dir_plain_t plain;
    const size_t n = hex_to(V_DIR_PLAIN, p, sizeof(p));
    TEST_ASSERT_TRUE(um_dir_plain_parse(p, n, &plain));
    return plain;
}

static void id_of(const char *hex, uint8_t id[UM_ID_LEN])
{
    TEST_ASSERT_EQUAL_size_t(UM_ID_LEN, hex_to(hex, id, UM_ID_LEN));
}

/* ---------------------------------------------------------------- pw_lock */

TEST_CASE("pw_lock: 4 free failures, then 60 s doubling up to 900 s; restore; the light's names are the same", "[um]")
{
    pw_lock_t l = { 0, 0 };
    const int64_t now = 50000;
    for (int i = 0; i < PW_LOCK_FREE_FAILS; i++) {
        TEST_ASSERT_EQUAL_UINT32(0, pw_lock_fail(&l, now));
    }
    TEST_ASSERT_EQUAL_UINT32(60, pw_lock_fail(&l, now));
    TEST_ASSERT_EQUAL_UINT32(60, pw_lock_remaining_s(&l, now));
    TEST_ASSERT_EQUAL_UINT32(120, pw_lock_fail(&l, now + 60000));
    TEST_ASSERT_EQUAL_UINT32(240, pw_lock_fail(&l, now));
    TEST_ASSERT_EQUAL_UINT32(480, pw_lock_fail(&l, now));
    TEST_ASSERT_EQUAL_UINT32(900, pw_lock_fail(&l, now));
    TEST_ASSERT_EQUAL_UINT32(900, pw_lock_fail(&l, now));
    TEST_ASSERT_EQUAL_UINT32(900, pw_lock_duration_s(UINT16_MAX));
    TEST_ASSERT_EQUAL_UINT32(120, pw_lock_restore(&l, 6, 7));
    TEST_ASSERT_EQUAL_UINT32(120, pw_lock_remaining_s(&l, 7));
    TEST_ASSERT_EQUAL_UINT32(0, pw_lock_restore(&l, 3, 7));
    TEST_ASSERT_EQUAL_UINT16(0, l.fails);
    pw_lock_reset(&l);
    TEST_ASSERT_EQUAL_UINT32(0, pw_lock_remaining_s(&l, now));
    TEST_ASSERT_EQUAL_UINT32(0, pw_lock_fail(NULL, now));
    TEST_ASSERT_EQUAL_UINT32(0, pw_lock_remaining_s(NULL, now));
    /* lamp_auth.h maps onto it unchanged */
    TEST_ASSERT_EQUAL_INT(PW_LOCK_FREE_FAILS, AUTH_LOCK_FREE_FAILS);
    TEST_ASSERT_EQUAL_INT(PW_LOCK_BASE_S, AUTH_LOCK_BASE_S);
    TEST_ASSERT_EQUAL_INT(PW_LOCK_MAX_S, AUTH_LOCK_MAX_S);
    auth_lock_t a = { 0, 0 };
    for (uint16_t i = 1; i <= 12; i++) {
        TEST_ASSERT_EQUAL_UINT32(pw_lock_duration_s(i), auth_lock_fail(&a, now));
    }
}

/* ---------------------------------------------------------------- token */

TEST_CASE("um token: parse the vector, fields, signed bytes and round trip", "[um]")
{
    uint8_t raw[UM_TOKEN_LEN];
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_LEN, b64_to(V_TOKEN, raw, sizeof(raw)));
    um_token_t t;
    TEST_ASSERT_TRUE(um_token_parse(raw, sizeof(raw), &t));
    expect_hex(V_KID, t.kid, UM_KID_LEN);
    expect_hex(V_USER1_ID, t.user, UM_ID_LEN);
    TEST_ASSERT_EQUAL_UINT32(4, t.gen);
    TEST_ASSERT_EQUAL_UINT8(UM_ROLE_USER, t.role);
    TEST_ASSERT_EQUAL_UINT32(V_TOKEN_IAT, t.iat);
    TEST_ASSERT_EQUAL_UINT32(V_TOKEN_EXP, t.exp);
    expect_hex(V_PK_PHONE, t.pk_phone, UM_PK_LEN);
    TEST_ASSERT_EQUAL_MEMORY(raw + UM_TOKEN_BODY_LEN, t.sig, UM_SIG_LEN);

    uint8_t s[256];
    const size_t n = um_token_signed(&t, s, sizeof(s));
    expect_hex(V_TOKEN_SIGNED, s, n);
    TEST_ASSERT_EQUAL_size_t(0, um_token_signed(&t, s, n - 1));
    uint8_t back[UM_TOKEN_LEN];
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_LEN, um_token_encode(&t, back, sizeof(back)));
    TEST_ASSERT_EQUAL_MEMORY(raw, back, UM_TOKEN_LEN);
    TEST_ASSERT_EQUAL_size_t(0, um_token_encode(&t, back, UM_TOKEN_LEN - 1));

    um_token_t admin = token_of(V_TOKEN_ADMIN);
    TEST_ASSERT_EQUAL_UINT8(UM_ROLE_ADMIN, admin.role);
    expect_hex(V_USER0_ID, admin.user, UM_ID_LEN);
}

TEST_CASE("um token: tampered signs other bytes; wrong kid; bad formats and lengths are refused", "[um]")
{
    um_token_t t = token_of(V_TOKEN_TAMPERED);
    TEST_ASSERT_EQUAL_UINT32(5, t.gen); /* changed after signing: the signature covers other bytes */
    uint8_t s[256];
    const size_t n = um_token_signed(&t, s, sizeof(s));
    expect_hex(V_TOKEN_TAMPERED_SIGNED, s, n);
    uint8_t orig[256];
    TEST_ASSERT_EQUAL_size_t(n, hex_to(V_TOKEN_SIGNED, orig, sizeof(orig)));
    TEST_ASSERT_FALSE(memcmp(orig, s, n) == 0);

    um_token_t w = token_of(V_TOKEN_WRONG_KID);
    expect_hex(V_KID_OTHER, w.kid, UM_KID_LEN);

    const char *bad[] = { V_TOKEN_BAD_0, V_TOKEN_BAD_1, V_TOKEN_BAD_2, V_TOKEN_BAD_3, V_TOKEN_BAD_4, V_TOKEN_BAD_5 };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint8_t raw[UM_TOKEN_LEN];
        memset(raw, 0x5a, sizeof(raw));
        TEST_ASSERT_EQUAL_size_t(UM_TOKEN_BODY_LEN, hex_to(bad[i], raw, sizeof(raw)));
        TEST_ASSERT_FALSE(um_token_parse(raw, sizeof(raw), &w));
        static const uint8_t zero[sizeof(w)] = { 0 };
        TEST_ASSERT_EQUAL_MEMORY(zero, &w, sizeof(w)); /* zeroed on failure */
    }
    uint8_t raw[UM_TOKEN_LEN + 1];
    TEST_ASSERT_EQUAL_size_t(UM_TOKEN_LEN, b64_to(V_TOKEN, raw, sizeof(raw)));
    TEST_ASSERT_FALSE(um_token_parse(raw, UM_TOKEN_LEN - 1, &w));
    TEST_ASSERT_FALSE(um_token_parse(raw, UM_TOKEN_LEN + 1, &w));
    TEST_ASSERT_FALSE(um_token_parse(NULL, UM_TOKEN_LEN, &w));
    TEST_ASSERT_FALSE(um_token_parse(raw, UM_TOKEN_LEN, NULL));
}

/* ---------------------------------------------------------------- directory */

TEST_CASE("um directory: header, signed bytes, plaintext and round trip against the vector", "[um]")
{
    static uint8_t raw[UM_DIR_MAX + 8];
    const size_t len = b64_to(V_DIR, raw, sizeof(raw));
    um_dir_hdr_t h;
    um_dir_view_t v;
    TEST_ASSERT_TRUE(um_dir_parse(raw, len, &h, &v));
    expect_hex(V_KID, h.kid, UM_KID_LEN);
    TEST_ASSERT_EQUAL_UINT32(V_DIR_SEQ, h.seq);
    TEST_ASSERT_EQUAL_UINT32(V_DIR_ISSUED, h.issued);
    TEST_ASSERT_EQUAL_UINT32(V_ITER, h.iter);
    expect_hex(V_DIR_HEADER, v.header, UM_DIR_HDR_LEN);
    expect_hex(V_DIR_CT, v.ct, v.ct_len);
    expect_hex(V_DIR_SIG, v.sig, UM_SIG_LEN);
    static uint8_t s[UM_SIGNED_MAX];
    const size_t n = um_dir_signed(&v, s, sizeof(s));
    expect_hex(V_DIR_SIGNED, s, n);

    uint8_t hdr[UM_DIR_HDR_LEN];
    TEST_ASSERT_EQUAL_size_t(UM_DIR_HDR_LEN, um_dir_header(&h, hdr, sizeof(hdr)));
    TEST_ASSERT_EQUAL_MEMORY(raw, hdr, UM_DIR_HDR_LEN);
    static uint8_t back[UM_DIR_MAX];
    TEST_ASSERT_EQUAL_size_t(len, um_dir_assemble(&h, v.ct, v.ct_len, v.sig, back, sizeof(back)));
    TEST_ASSERT_EQUAL_MEMORY(raw, back, len);
    TEST_ASSERT_EQUAL_size_t(0, um_dir_assemble(&h, v.ct, v.ct_len - 1, v.sig, back, sizeof(back)));
    TEST_ASSERT_EQUAL_size_t(0, um_dir_assemble(&h, v.ct, v.ct_len, v.sig, back, len - 1));

    um_dir_plain_t p = vector_plain();
    TEST_ASSERT_EQUAL_UINT8(3, p.n_users);
    TEST_ASSERT_EQUAL_UINT8(1, p.n_gws);
    expect_hex(V_USER0_ID, p.users[0].id, UM_ID_LEN);
    TEST_ASSERT_EQUAL_UINT8(UM_ROLE_ADMIN, p.users[0].role);
    TEST_ASSERT_EQUAL_UINT32(4, p.users[1].gen);
    expect_hex(V_USER2_VER, p.users[2].verifier, UM_VERIFIER_LEN);
    expect_hex(V_GW_ID, p.gws[0].gw_id, UM_GW_ID_LEN);
    expect_hex(V_PKH, p.gws[0].pkh, UM_PKH_LEN);
    uint8_t enc[UM_DIR_PLAIN_MAX];
    const size_t pn = um_dir_plain_encode(&p, enc, sizeof(enc));
    expect_hex(V_DIR_PLAIN, enc, pn);
    TEST_ASSERT_EQUAL_size_t(0, um_dir_plain_encode(&p, enc, pn - 1));
    TEST_ASSERT_EQUAL_UINT16(pn + UM_TAG_LEN, h.ct_len);

    uint8_t id[UM_ID_LEN];
    id_of(V_USER2_ID, id);
    TEST_ASSERT_EQUAL_INT(2, um_dir_find_user(&p, id));
    id[0] ^= 1;
    TEST_ASSERT_EQUAL_INT(-1, um_dir_find_user(&p, id));
    uint8_t gw[UM_GW_ID_LEN], pkh[UM_PKH_LEN];
    hex_to(V_GW_ID, gw, sizeof(gw));
    hex_to(V_PKH, pkh, sizeof(pkh));
    TEST_ASSERT_TRUE(um_dir_has_gw(&p, gw, pkh));
    pkh[7] ^= 1;
    TEST_ASSERT_FALSE(um_dir_has_gw(&p, gw, pkh));
}

TEST_CASE("um directory: largest (605 bytes), tampered, lower seq, wrong kid and bad headers", "[um]")
{
    static uint8_t raw[UM_DIR_MAX + 8];
    size_t len = b64_to(V_DIR_MAX, raw, sizeof(raw));
    TEST_ASSERT_EQUAL_size_t(UM_DIR_MAX, len);
    TEST_ASSERT_EQUAL_size_t(605, UM_DIR_MAX);
    um_dir_hdr_t h;
    um_dir_view_t v;
    TEST_ASSERT_TRUE(um_dir_parse(raw, len, &h, &v));
    uint8_t p[UM_DIR_PLAIN_MAX];
    um_dir_plain_t plain;
    TEST_ASSERT_EQUAL_size_t(UM_DIR_PLAIN_MAX, hex_to(V_DIR_MAX_PLAIN, p, sizeof(p)));
    TEST_ASSERT_TRUE(um_dir_plain_parse(p, UM_DIR_PLAIN_MAX, &plain));
    TEST_ASSERT_EQUAL_UINT8(8, plain.n_users);
    TEST_ASSERT_EQUAL_UINT8(8, plain.n_gws);
    TEST_ASSERT_FALSE(um_dir_parse(raw, len + 1, &h, &v)); /* above UM_DIR_MAX */

    len = b64_to(V_DIR_TAMPERED, raw, sizeof(raw));
    TEST_ASSERT_TRUE(um_dir_parse(raw, len, &h, &v));
    static uint8_t s[UM_SIGNED_MAX];
    expect_hex(V_DIR_TAMPERED_SIGNED, s, um_dir_signed(&v, s, sizeof(s)));

    uint8_t kid[UM_KID_LEN];
    hex_to(V_KID, kid, sizeof(kid));
    len = b64_to(V_DIR_LOWER, raw, sizeof(raw));
    TEST_ASSERT_TRUE(um_dir_parse(raw, len, &h, &v));
    TEST_ASSERT_EQUAL_UINT32(4, h.seq);
    TEST_ASSERT_EQUAL_INT(UM_DIR_NOT_NEWER, um_dir_order(kid, true, V_DIR_SEQ, &h));
    TEST_ASSERT_EQUAL_INT(UM_DIR_NEWER, um_dir_order(kid, false, 0, &h)); /* pending: nothing stored */
    h.seq = V_DIR_SEQ;
    TEST_ASSERT_EQUAL_INT(UM_DIR_NOT_NEWER, um_dir_order(kid, true, V_DIR_SEQ, &h));
    h.seq = V_DIR_SEQ + 1;
    TEST_ASSERT_EQUAL_INT(UM_DIR_NEWER, um_dir_order(kid, true, V_DIR_SEQ, &h));
    len = b64_to(V_DIR_WRONG_KID, raw, sizeof(raw));
    TEST_ASSERT_TRUE(um_dir_parse(raw, len, &h, &v));
    TEST_ASSERT_EQUAL_INT(UM_DIR_WRONG_KID, um_dir_order(kid, true, V_DIR_SEQ, &h));
    TEST_ASSERT_EQUAL_INT(UM_DIR_WRONG_KID, um_dir_order(kid, false, 0, &h));

    len = b64_to(V_DIR, raw, sizeof(raw));
    TEST_ASSERT_TRUE(um_dir_parse(raw, len, &h, &v));
    TEST_ASSERT_FALSE(um_dir_parse(raw, len - 1, &h, &v)); /* ct_len no longer fits */
    static const um_dir_hdr_t zero_h; /* static: its padding is zero too */
    TEST_ASSERT_EQUAL_MEMORY(&zero_h, &h, sizeof(h));
    static uint8_t bad[UM_DIR_MAX];
    memcpy(bad, raw, len);
    bad[0] = 2; /* version */
    TEST_ASSERT_FALSE(um_dir_parse(bad, len, &h, &v));
    memcpy(bad, raw, len);
    memset(bad + 9, 0, 4); /* seq 0 */
    TEST_ASSERT_FALSE(um_dir_parse(bad, len, &h, &v));
    memcpy(bad, raw, len);
    memset(bad + 33, 0, 4); /* iter 0 */
    TEST_ASSERT_FALSE(um_dir_parse(bad, len, &h, &v));
    memcpy(bad, raw, len);
    bad[33] = 0x00; bad[34] = 0x0f; bad[35] = 0x42; bad[36] = 0x41; /* iter 1000001 */
    TEST_ASSERT_FALSE(um_dir_parse(bad, len, &h, &v));
    bad[36] = 0x40; /* iter 1000000 */
    TEST_ASSERT_TRUE(um_dir_parse(bad, len, &h, &v));
    TEST_ASSERT_FALSE(um_dir_parse(raw, 50, &h, &v));
    TEST_ASSERT_FALSE(um_dir_parse(NULL, len, &h, &v));
}

TEST_CASE("um directory plaintext: the rules (users 1..8, roles, no id twice, gateways 0..8, nothing after)", "[um]")
{
    const char *bad[] = { V_PLAIN_BAD_0, V_PLAIN_BAD_1, V_PLAIN_BAD_2, V_PLAIN_BAD_3,
                          V_PLAIN_BAD_4, V_PLAIN_BAD_5, V_PLAIN_BAD_6 };
    static uint8_t p[1024];
    um_dir_plain_t out;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        const size_t n = hex_to(bad[i], p, sizeof(p));
        TEST_ASSERT_FALSE(um_dir_plain_parse(p, n, &out));
        TEST_ASSERT_EQUAL_UINT8(0, out.n_users);
    }
    um_dir_plain_t good = vector_plain();
    uint8_t enc[UM_DIR_PLAIN_MAX];
    good.users[1].role = 2;
    TEST_ASSERT_EQUAL_size_t(0, um_dir_plain_encode(&good, enc, sizeof(enc)));
    good = vector_plain();
    memcpy(good.users[2].id, good.users[0].id, UM_ID_LEN);
    TEST_ASSERT_EQUAL_size_t(0, um_dir_plain_encode(&good, enc, sizeof(enc)));
    good = vector_plain();
    good.n_users = 0;
    TEST_ASSERT_EQUAL_size_t(0, um_dir_plain_encode(&good, enc, sizeof(enc)));
}

/* ---------------------------------------------------------------- certificate, k_dir_box */

TEST_CASE("um certificate and k_dir_box: layouts and signed bytes against the vector", "[um]")
{
    uint8_t raw[UM_CERT_LEN + 4];
    TEST_ASSERT_EQUAL_size_t(UM_CERT_LEN, b64_to(V_CERT, raw, sizeof(raw)));
    um_cert_t c;
    TEST_ASSERT_TRUE(um_cert_parse(raw, UM_CERT_LEN, &c));
    expect_hex(V_KID, c.kid, UM_KID_LEN);
    expect_hex(V_GW_ID, c.gw_id, UM_GW_ID_LEN);
    expect_hex(V_IDK, c.pk, UM_PK_LEN);
    TEST_ASSERT_EQUAL_UINT32(1767225600u, c.iat);
    uint8_t s[256];
    expect_hex(V_CERT_SIGNED, s, um_cert_signed(&c, s, sizeof(s)));
    uint8_t back[UM_CERT_LEN];
    TEST_ASSERT_EQUAL_size_t(UM_CERT_LEN, um_cert_encode(&c, back, sizeof(back)));
    TEST_ASSERT_EQUAL_MEMORY(raw, back, UM_CERT_LEN);

    TEST_ASSERT_EQUAL_size_t(UM_CERT_LEN, b64_to(V_CERT_TAMPERED, raw, sizeof(raw)));
    TEST_ASSERT_TRUE(um_cert_parse(raw, UM_CERT_LEN, &c));
    expect_hex(V_CERT_TAMPERED_SIGNED, s, um_cert_signed(&c, s, sizeof(s)));
    TEST_ASSERT_EQUAL_size_t(UM_CERT_LEN, b64_to(V_CERT_WRONG_KID, raw, sizeof(raw)));
    TEST_ASSERT_TRUE(um_cert_parse(raw, UM_CERT_LEN, &c));
    expect_hex(V_KID_OTHER, c.kid, UM_KID_LEN);
    raw[15] = 0x02; /* pk compressed */
    TEST_ASSERT_FALSE(um_cert_parse(raw, UM_CERT_LEN, &c));
    TEST_ASSERT_FALSE(um_cert_parse(raw, UM_CERT_LEN - 1, &c));

    uint8_t box[UM_KBOX_LEN + 4];
    TEST_ASSERT_EQUAL_size_t(UM_KBOX_LEN, b64_to(V_KBOX, box, sizeof(box)));
    um_kbox_t k;
    TEST_ASSERT_TRUE(um_kbox_parse(box, UM_KBOX_LEN, &k));
    uint8_t pk_d[UM_PK_LEN];
    hex_to(V_PK_D, pk_d, sizeof(pk_d));
    uint8_t salt[UM_KBOX_SALT_LEN];
    um_kbox_salt(k.pk_e, pk_d, salt);
    expect_hex(V_KBOX_SALT, salt, sizeof(salt));
    uint8_t kb[UM_KBOX_LEN];
    TEST_ASSERT_EQUAL_size_t(UM_KBOX_LEN, um_kbox_encode(&k, kb, sizeof(kb)));
    TEST_ASSERT_EQUAL_MEMORY(box, kb, UM_KBOX_LEN);
    TEST_ASSERT_FALSE(um_kbox_parse(box, UM_KBOX_LEN - 1, &k));
    box[0] = 0x03;
    TEST_ASSERT_FALSE(um_kbox_parse(box, UM_KBOX_LEN, &k));
}

/* ---------------------------------------------------------------- key and MAC inputs */

TEST_CASE("um key inputs: login and call boxes, route MAC and session.token against the vector", "[um]")
{
    uint8_t nonce[UM_NONCE_LEN], pk_e[UM_PK_LEN], idk[UM_PK_LEN], h[UM_HASH_LEN];
    hex_to(V_IDK, idk, sizeof(idk));

    hex_to(V_LOGIN_NONCE, nonce, sizeof(nonce));
    hex_to(V_LOGIN_PK_E, pk_e, sizeof(pk_e));
    uint8_t bs[UM_BOX_SALT_LEN];
    um_box_salt(nonce, pk_e, idk, bs);
    expect_hex(V_LOGIN_SALT, bs, sizeof(bs));

    uint8_t z1[UM_KEY_LEN], z2[UM_KEY_LEN], z3[UM_KEY_LEN];
    hex_to(V_CALL_NONCE, nonce, sizeof(nonce));
    hex_to(V_CALL_PK_E, pk_e, sizeof(pk_e));
    hex_to(V_CALL_Z1, z1, sizeof(z1));
    hex_to(V_CALL_Z2, z2, sizeof(z2));
    hex_to(V_CALL_TOKEN_SHA, h, sizeof(h));
    uint8_t ikm[UM_CALL_IKM_LEN];
    um_call_ikm(z1, z2, ikm);
    expect_hex(V_CALL_IKM, ikm, sizeof(ikm));
    uint8_t cs[UM_CALL_SALT_LEN];
    um_call_salt(nonce, pk_e, idk, h, cs);
    expect_hex(V_CALL_SALT, cs, sizeof(cs));

    hex_to(V_ROUTE_TOKEN_SHA, h, sizeof(h));
    uint8_t in[UM_ROUTE_INPUT_MAX];
    const char *dev = V_ROUTE_DEV;
    expect_hex(V_ROUTE_IN_BLE, in, um_route_mac_input(dev, strlen(dev), "ble", h, in, sizeof(in)));
    expect_hex(V_ROUTE_IN_NONE, in, um_route_mac_input(dev, strlen(dev), NULL, h, in, sizeof(in)));
    expect_hex(V_ROUTE_IN_NONE, in, um_route_mac_input(dev, strlen(dev), "", h, in, sizeof(in)));
    TEST_ASSERT_EQUAL_size_t(0, um_route_mac_input(dev, strlen(dev), "wifi", h, in, sizeof(in)));
    TEST_ASSERT_EQUAL_size_t(0, um_route_mac_input(dev, 0, "ble", h, in, sizeof(in)));
    TEST_ASSERT_EQUAL_size_t(0, um_route_mac_input(dev, UM_DEV_MAX + 1, "ble", h, in, sizeof(in)));
    TEST_ASSERT_EQUAL_size_t(0, um_route_mac_input(dev, strlen(dev), "ble", h, in, 10));
    char long_dev[UM_DEV_MAX];
    memset(long_dev, 'a', sizeof(long_dev));
    TEST_ASSERT_EQUAL_size_t(UM_ROUTE_INPUT_MAX, um_route_mac_input(long_dev, UM_DEV_MAX, "ble", h, in, sizeof(in)));

    uint8_t n_p[UM_NONCE_LEN], n_d[UM_NONCE_LEN];
    hex_to(V_TOK_Z1, z1, sizeof(z1));
    hex_to(V_TOK_Z2, z2, sizeof(z2));
    hex_to(V_TOK_Z3, z3, sizeof(z3));
    hex_to(V_TOK_NP, n_p, sizeof(n_p));
    hex_to(V_TOK_ND, n_d, sizeof(n_d));
    hex_to(V_TOK_SHA, h, sizeof(h));
    uint8_t tikm[UM_TOK_IKM_LEN], tsalt[UM_TOK_SALT_LEN];
    um_tok_ikm(z1, z2, z3, tikm);
    expect_hex(V_TOK_IKM, tikm, sizeof(tikm));
    um_tok_salt(n_p, n_d, h, tsalt);
    expect_hex(V_TOK_SALT, tsalt, sizeof(tsalt));
    TEST_ASSERT_EQUAL_STRING("OLP1 token p2d", UM_L_TOK_P2D);
    TEST_ASSERT_EQUAL_STRING("OLP1 token d2p", UM_L_TOK_D2P);
}

/* ---------------------------------------------------------------- token check, roles */

TEST_CASE("um token check: kid, expiry, user, gen; the role comes from the directory", "[um]")
{
    const um_dir_plain_t dir = vector_plain();
    uint8_t kid[UM_KID_LEN];
    hex_to(V_KID, kid, sizeof(kid));
    cmd_role_t role = CMD_ROLE_ADMIN;
    const uint32_t now = V_TOKEN_IAT + 10;

    um_token_t t = token_of(V_TOKEN);
    TEST_ASSERT_EQUAL_INT(UM_TOK_OK, um_token_check(&t, kid, &dir, now, &role));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_USER, role);
    TEST_ASSERT_EQUAL_INT(UM_TOK_EXPIRED, um_token_check(&t, kid, &dir, V_TOKEN_EXP, &role));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_NONE, role);
    TEST_ASSERT_EQUAL_INT(UM_TOK_OK, um_token_check(&t, kid, &dir, V_TOKEN_EXP - 1, &role));

    um_token_t a = token_of(V_TOKEN_ADMIN);
    TEST_ASSERT_EQUAL_INT(UM_TOK_OK, um_token_check(&a, kid, &dir, now, &role));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_ADMIN, role);
    um_dir_plain_t demoted = dir;
    demoted.users[0].role = UM_ROLE_USER; /* the same gen here: the role still comes from the directory */
    TEST_ASSERT_EQUAL_INT(UM_TOK_OK, um_token_check(&a, kid, &demoted, now, &role));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_USER, role);
    demoted.users[0].gen = 2; /* a role change raises gen: the old token is refused */
    TEST_ASSERT_EQUAL_INT(UM_TOK_OLD_GEN, um_token_check(&a, kid, &demoted, now, &role));

    um_token_t old = token_of(V_TOKEN_OLD_GEN);
    TEST_ASSERT_EQUAL_INT(UM_TOK_OLD_GEN, um_token_check(&old, kid, &dir, now, &role));
    um_token_t older = token_of(V_TOKEN_OLDER_PW);
    TEST_ASSERT_EQUAL_INT(UM_TOK_OLD_GEN, um_token_check(&older, kid, &dir, now, &role));
    um_token_t w = token_of(V_TOKEN_WRONG_KID);
    TEST_ASSERT_EQUAL_INT(UM_TOK_WRONG_KID, um_token_check(&w, kid, &dir, now, &role));

    um_dir_plain_t removed = dir;
    removed.users[1] = removed.users[2];
    removed.n_users = 2;
    TEST_ASSERT_EQUAL_INT(UM_TOK_NO_USER, um_token_check(&t, kid, &removed, now, &role));
    TEST_ASSERT_EQUAL_INT(UM_TOK_NO_USER, um_token_check(&t, kid, NULL, now, &role));
    TEST_ASSERT_EQUAL_INT(UM_TOK_WRONG_KID, um_token_check(NULL, kid, &dir, now, &role));

    TEST_ASSERT_NULL(um_tok_error(UM_TOK_OK));
    TEST_ASSERT_EQUAL_STRING("wrong_um", um_tok_error(UM_TOK_WRONG_KID));
    TEST_ASSERT_EQUAL_STRING("expired", um_tok_error(UM_TOK_EXPIRED));
    TEST_ASSERT_EQUAL_STRING("auth_required", um_tok_error(UM_TOK_NO_USER));
    TEST_ASSERT_EQUAL_STRING("auth_required", um_tok_error(UM_TOK_OLD_GEN));
}

TEST_CASE("um roles: the role byte maps to the op table and the web login, nothing else", "[um]")
{
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_USER, um_role_cmd(UM_ROLE_USER));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_ADMIN, um_role_cmd(UM_ROLE_ADMIN));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_NONE, um_role_cmd(0));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_NONE, um_role_cmd(2));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_NONE, um_role_cmd(4));
    TEST_ASSERT_EQUAL_INT(CMD_ROLE_NONE, um_role_cmd(0xff));
    auth_role_t r = AUTH_ROLE_USER;
    TEST_ASSERT_TRUE(um_role_auth(UM_ROLE_ADMIN, &r));
    TEST_ASSERT_EQUAL_INT(AUTH_ROLE_ADMIN, r);
    TEST_ASSERT_TRUE(um_role_auth(UM_ROLE_USER, &r));
    TEST_ASSERT_EQUAL_INT(AUTH_ROLE_USER, r);
    TEST_ASSERT_FALSE(um_role_auth(2, &r));
    TEST_ASSERT_FALSE(um_role_auth(UM_ROLE_USER, NULL));
    TEST_ASSERT_TRUE(um_role_is_admin(UM_ROLE_ADMIN));
    TEST_ASSERT_FALSE(um_role_is_admin(UM_ROLE_USER));
    TEST_ASSERT_FALSE(um_role_is_admin(2)); /* the admin bit alone is no valid role */
}

/* ---------------------------------------------------------------- time floor */

TEST_CASE("um time floor: the vector cases (raise, estimate, 6 h save, token validity)", "[um]")
{
    for (size_t c = 0; c < sizeof(V_TIME) / sizeof(V_TIME[0]); c++) {
        um_time_t t;
        memset(&t, 0xa5, sizeof(t));
        for (int i = 0; i < V_TIME[c].n; i++) {
            const time_step_t *s = &V_TIME[c].steps[i];
            uint32_t value = 0;
            switch (s->op) {
            case 'B':
                um_time_boot(&t, s->v);
                break;
            case 'R':
                (void)um_time_raise(&t, s->v, s->up);
                break;
            case 'E':
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(s->expect, um_time_estimate(&t, s->up, s->sntp, s->sntp_v),
                                                 V_TIME[c].name);
                break;
            case 'S': {
                const bool due = um_time_save_due(&t, s->up, &value);
                TEST_ASSERT_EQUAL_MESSAGE(s->expect != 0, due, V_TIME[c].name);
                if (due) {
                    um_time_saved(&t, value);
                }
                TEST_ASSERT_EQUAL_UINT32_MESSAGE(s->stored_after, t.stored, V_TIME[c].name);
                break;
            }
            case 'V':
                TEST_ASSERT_EQUAL_MESSAGE(s->expect != 0, um_time_token_ok(um_time_offline(&t, s->up), s->v),
                                          V_TIME[c].name);
                break;
            default:
                TEST_FAIL_MESSAGE("unknown step");
            }
        }
    }
}

TEST_CASE("um time floor: raise only upward, uptime never runs back, saturates", "[um]")
{
    um_time_t t;
    um_time_boot(&t, 0);
    TEST_ASSERT_FALSE(um_time_raise(&t, UM_TIME_MIN - 1, 5));
    TEST_ASSERT_TRUE(um_time_raise(&t, UM_TIME_MIN, 5));
    TEST_ASSERT_FALSE(um_time_raise(&t, UM_TIME_MIN, 5));      /* equal: no change */
    TEST_ASSERT_FALSE(um_time_raise(&t, UM_TIME_MIN + 4, 10)); /* the estimate is already + 5 */
    TEST_ASSERT_EQUAL_UINT32(UM_TIME_MIN + 5, um_time_offline(&t, 10));
    TEST_ASSERT_EQUAL_UINT32(UM_TIME_MIN, um_time_offline(&t, 1)); /* before floor_up_s: no negative elapsed time */
    um_time_boot(&t, UINT32_MAX - 1);
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, um_time_offline(&t, 100));
    TEST_ASSERT_FALSE(um_time_raise(NULL, UM_TIME_MIN, 1));
    TEST_ASSERT_FALSE(um_time_save_due(NULL, 1, NULL));
    TEST_ASSERT_TRUE(um_time_token_ok(1, 2));
    TEST_ASSERT_FALSE(um_time_token_ok(2, 2));
}

/* ---------------------------------------------------------------- passwords, web sessions */

TEST_CASE("um password lookup: one verifier against every user, the failure lock counts", "[um]")
{
    const um_dir_plain_t dir = vector_plain();
    uint8_t ver[UM_VERIFIER_LEN], wrong[UM_VERIFIER_LEN];
    hex_to(V_USER1_VER, ver, sizeof(ver));
    hex_to(V_WRONG_VER, wrong, sizeof(wrong));
    pw_lock_t lock = { 0, 0 };
    int idx = 7;
    uint32_t secs = 7;
    const int64_t now = 1000;

    TEST_ASSERT_EQUAL_INT(UM_PW_OK, um_pw_check(&lock, now, &dir, ver, &idx, &secs));
    TEST_ASSERT_EQUAL_INT(1, idx);
    TEST_ASSERT_EQUAL_UINT32(0, secs);
    hex_to(V_USER0_VER, ver, sizeof(ver));
    TEST_ASSERT_EQUAL_INT(UM_PW_OK, um_pw_check(&lock, now, &dir, ver, &idx, NULL));
    TEST_ASSERT_EQUAL_INT(0, idx);
    TEST_ASSERT_EQUAL_UINT8(UM_ROLE_ADMIN, dir.users[idx].role);

    for (int i = 0; i < PW_LOCK_FREE_FAILS; i++) {
        TEST_ASSERT_EQUAL_INT(UM_PW_WRONG, um_pw_check(&lock, now, &dir, wrong, &idx, &secs));
        TEST_ASSERT_EQUAL_INT(-1, idx);
        TEST_ASSERT_EQUAL_UINT32(0, secs);
    }
    TEST_ASSERT_EQUAL_INT(UM_PW_WRONG, um_pw_check(&lock, now, &dir, wrong, &idx, &secs));
    TEST_ASSERT_EQUAL_UINT32(60, secs);
    /* locked: even the right password is not checked, nothing more is counted */
    TEST_ASSERT_EQUAL_INT(UM_PW_LOCKED, um_pw_check(&lock, now + 1000, &dir, ver, &idx, &secs));
    TEST_ASSERT_EQUAL_INT(-1, idx);
    TEST_ASSERT_EQUAL_UINT32(59, secs);
    TEST_ASSERT_EQUAL_UINT16(5, lock.fails);
    TEST_ASSERT_EQUAL_INT(UM_PW_OK, um_pw_check(&lock, now + 60000, &dir, ver, &idx, &secs));
    TEST_ASSERT_EQUAL_UINT16(0, lock.fails);
    TEST_ASSERT_EQUAL_INT(UM_PW_WRONG, um_pw_check(&lock, now, NULL, ver, &idx, &secs));
}

TEST_CASE("um web sessions: user id and gen survive NVS; a newer directory ends changed or removed users", "[um]")
{
    const um_dir_plain_t dir = vector_plain();
    uint8_t u0[UM_ID_LEN], u1[UM_ID_LEN], u2[UM_ID_LEN];
    id_of(V_USER0_ID, u0);
    id_of(V_USER1_ID, u1);
    id_of(V_USER2_ID, u2);
    auth_sess_table_t t;
    auth_sess_init(&t);
    uint8_t h[AUTH_HASH_LEN];
    memset(h, 1, sizeof(h));
    TEST_ASSERT_TRUE(auth_sess_add_user(&t, h, AUTH_ROLE_ADMIN, 1767225600, true, u0, 1)); /* current */
    memset(h, 2, sizeof(h));
    TEST_ASSERT_TRUE(auth_sess_add_user(&t, h, AUTH_ROLE_USER, 1767225600, true, u1, 3)); /* gen 4 now: ends */
    memset(h, 3, sizeof(h));
    TEST_ASSERT_TRUE(auth_sess_add(&t, h, AUTH_ROLE_USER, 1767225600, true)); /* no user: ends */
    memset(h, 4, sizeof(h));
    TEST_ASSERT_TRUE(auth_sess_add_user(&t, h, AUTH_ROLE_USER, 1767225600, false, u2, 2)); /* current */
    TEST_ASSERT_FALSE(auth_sess_add_user(&t, h, AUTH_ROLE_USER, 0, false, NULL, 1));

    static uint8_t buf[AUTH_SESS_BLOB_MAX];
    const size_t len = auth_sess_encode(&t, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_size_t(2 + 4 * AUTH_SESS_REC_V2_LEN, len);
    TEST_ASSERT_EQUAL_UINT8(2, buf[0]);
    auth_sess_table_t back;
    TEST_ASSERT_TRUE(auth_sess_decode(buf, len, &back));
    TEST_ASSERT_EQUAL_UINT8(4, back.count);
    TEST_ASSERT_TRUE(back.items[1].um);
    TEST_ASSERT_EQUAL_MEMORY(u1, back.items[1].user, UM_ID_LEN);
    TEST_ASSERT_EQUAL_UINT32(3, back.items[1].user_gen);
    TEST_ASSERT_FALSE(back.items[2].um);
    TEST_ASSERT_EQUAL_INT64(0, back.items[3].expires);

    TEST_ASSERT_EQUAL_size_t(2, um_web_prune(&back, &dir));
    TEST_ASSERT_EQUAL_UINT8(2, back.count);
    TEST_ASSERT_EQUAL_MEMORY(u0, back.items[0].user, UM_ID_LEN);
    TEST_ASSERT_EQUAL_MEMORY(u2, back.items[1].user, UM_ID_LEN);
    TEST_ASSERT_EQUAL_size_t(0, um_web_prune(&back, &dir));
    um_dir_plain_t gone = dir;
    gone.n_users = 1; /* only the admin is left */
    TEST_ASSERT_EQUAL_size_t(1, um_web_prune(&back, &gone));
    TEST_ASSERT_TRUE(um_user_current(&gone, u0, 1));
    TEST_ASSERT_FALSE(um_user_current(&gone, u0, 0));
    TEST_ASSERT_FALSE(um_user_current(&gone, u2, 2));

    /* a version-2 record without a user must carry no user data; the flag is 0 or 1 */
    buf[2 + AUTH_SESS_REC_V2_LEN * 2 + AUTH_SESS_REC_V1_LEN + 1] = 0x01; /* user byte of the plain session */
    TEST_ASSERT_FALSE(auth_sess_decode(buf, len, &back));
    TEST_ASSERT_EQUAL_size_t(len, auth_sess_encode(&t, buf, sizeof(buf)));
    buf[2 + AUTH_SESS_REC_V1_LEN] = 2; /* flag of the first record */
    TEST_ASSERT_FALSE(auth_sess_decode(buf, len, &back));
    TEST_ASSERT_EQUAL_size_t(len, auth_sess_encode(&t, buf, sizeof(buf)));
    TEST_ASSERT_FALSE(auth_sess_decode(buf, len - 1, &back));
}

TEST_CASE("um ids: 16 hex digits both ways", "[um]")
{
    uint8_t id[UM_ID_LEN];
    char hex[2 * UM_ID_LEN + 1];
    TEST_ASSERT_TRUE(um_id_unhex("A1a1a1a1a1a1a1A1", id));
    um_id_hex(id, hex);
    TEST_ASSERT_EQUAL_STRING("a1a1a1a1a1a1a1a1", hex);
    TEST_ASSERT_FALSE(um_id_unhex("a1a1a1a1a1a1a1a", id));
    TEST_ASSERT_FALSE(um_id_unhex("a1a1a1a1a1a1a1a1a", id));
    TEST_ASSERT_FALSE(um_id_unhex("a1a1a1a1a1a1a1ag", id));
    TEST_ASSERT_FALSE(um_id_unhex("", id));
    TEST_ASSERT_FALSE(um_id_unhex(NULL, id));
}

TEST_CASE("um session blob: rollback safe; back to version 1 once no user session is left; v1 reads without user",
          "[um]")
{
    /* a version-1 record exactly as the firmware before the user management wrote it */
    uint8_t v1[2 + AUTH_SESS_REC_V1_LEN];
    v1[0] = 1;
    v1[1] = 1;
    memset(v1 + 2, 0x5a, AUTH_HASH_LEN);
    v1[2 + AUTH_HASH_LEN] = AUTH_ROLE_USER;
    const int64_t exp = 1767225600LL + AUTH_SESS_TTL_S;
    for (int b = 0; b < 8; b++) {
        v1[2 + AUTH_HASH_LEN + 1 + b] = (uint8_t)(exp >> (8 * b));
    }
    auth_sess_table_t t;
    TEST_ASSERT_TRUE(auth_sess_decode(v1, sizeof(v1), &t));
    TEST_ASSERT_EQUAL_UINT8(1, t.count);
    TEST_ASSERT_FALSE(t.items[0].um);
    TEST_ASSERT_EQUAL_UINT32(0, t.items[0].user_gen);
    static const uint8_t zero[AUTH_USER_ID_LEN] = { 0 };
    TEST_ASSERT_EQUAL_MEMORY(zero, t.items[0].user, AUTH_USER_ID_LEN);
    /* written again byte for byte the same: an older firmware reads it after a rollback */
    uint8_t again[AUTH_SESS_BLOB_MAX];
    TEST_ASSERT_EQUAL_size_t(sizeof(v1), auth_sess_encode(&t, again, sizeof(again)));
    TEST_ASSERT_EQUAL_MEMORY(v1, again, sizeof(v1));

    /* one user management login makes it version 2; pruning it away goes back to version 1 */
    uint8_t u[UM_ID_LEN];
    id_of(V_USER1_ID, u);
    uint8_t h[AUTH_HASH_LEN];
    memset(h, 0x77, sizeof(h));
    TEST_ASSERT_TRUE(auth_sess_add_user(&t, h, AUTH_ROLE_USER, 1767225600, true, u, 3)); /* gen 4 in the vector */
    size_t len = auth_sess_encode(&t, again, sizeof(again));
    TEST_ASSERT_EQUAL_size_t(2 + 2 * AUTH_SESS_REC_V2_LEN, len);
    TEST_ASSERT_EQUAL_UINT8(2, again[0]);
    /* the v2 record starts with the v1 fields */
    TEST_ASSERT_EQUAL_MEMORY(v1 + 2, again + 2, AUTH_SESS_REC_V1_LEN);
    TEST_ASSERT_EQUAL_UINT8(0, again[2 + AUTH_SESS_REC_V1_LEN]); /* the old session has no user */
    /* a v2 blob with the length of a v1 table, and a v1 blob with v2 length, are refused */
    again[0] = 1;
    TEST_ASSERT_FALSE(auth_sess_decode(again, len, &t));
    TEST_ASSERT_FALSE(auth_sess_decode(v1, sizeof(v1) - 1, &t));

    TEST_ASSERT_TRUE(auth_sess_decode(v1, sizeof(v1), &t));
    TEST_ASSERT_TRUE(auth_sess_add_user(&t, h, AUTH_ROLE_USER, 1767225600, true, u, 3));
    TEST_ASSERT_TRUE(auth_sess_remove_hash(&t, h));
    len = auth_sess_encode(&t, again, sizeof(again));
    TEST_ASSERT_EQUAL_size_t(sizeof(v1), len);
    TEST_ASSERT_EQUAL_MEMORY(v1, again, sizeof(v1));

    /* without a directory every web session of a trusted light ends */
    TEST_ASSERT_TRUE(auth_sess_add_user(&t, h, AUTH_ROLE_ADMIN, 1767225600, true, u, 4));
    TEST_ASSERT_EQUAL_size_t(2, um_web_prune(&t, NULL));
    TEST_ASSERT_EQUAL_UINT8(0, t.count);
    TEST_ASSERT_EQUAL_size_t(0, um_web_prune(NULL, NULL));
}

TEST_CASE("um_ct_equal: equal, one bit apart at either end, zero length", "[um]")
{
    uint8_t a[UM_VERIFIER_LEN], b[UM_VERIFIER_LEN];
    memset(a, 0xa5, sizeof(a));
    memcpy(b, a, sizeof(b));
    TEST_ASSERT_TRUE(um_ct_equal(a, b, sizeof(a)));
    b[0] ^= 0x01;
    TEST_ASSERT_FALSE(um_ct_equal(a, b, sizeof(a)));
    b[0] ^= 0x01;
    b[UM_VERIFIER_LEN - 1] ^= 0x80;
    TEST_ASSERT_FALSE(um_ct_equal(a, b, sizeof(a)));
    TEST_ASSERT_TRUE(um_ct_equal(a, b, UM_VERIFIER_LEN - 1));
    TEST_ASSERT_TRUE(um_ct_equal(a, b, 0));
    /* the verifier lookup finds the first equal one and only an exact match */
    um_dir_plain_t p;
    memset(&p, 0, sizeof(p));
    p.n_users = 2;
    memcpy(p.users[1].verifier, a, sizeof(a));
    TEST_ASSERT_EQUAL_INT(1, um_dir_match_verifier(&p, a));
    TEST_ASSERT_EQUAL_INT(-1, um_dir_match_verifier(&p, b));
    TEST_ASSERT_EQUAL_INT(-1, um_dir_match_verifier(NULL, a));
}
