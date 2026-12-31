#include <jni.h>
#include <stdlib.h>

extern char *securl_call(char *in);
extern void securl_free(char *p);

JNIEXPORT jbyteArray JNICALL Java_cc_leafai_securl_1core_Native_call(JNIEnv *env, jobject self, jbyteArray in) {
  jsize n = (*env)->GetArrayLength(env, in);
  char *text = calloc((size_t)n + 1, 1);
  if (text == NULL) return NULL;
  (*env)->GetByteArrayRegion(env, in, 0, n, (jbyte *)text);
  char *out = securl_call(text);
  free(text);
  jsize m = (jsize)__builtin_strlen(out);
  jbyteArray reply = (*env)->NewByteArray(env, m);
  if (reply != NULL) (*env)->SetByteArrayRegion(env, reply, 0, m, (jbyte *)out);
  securl_free(out);
  return reply;
}
