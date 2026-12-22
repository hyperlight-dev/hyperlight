#define _POSIX_MONOTONIC_CLOCK 1

// Included from hyperlight_guest_capi/include
#include "hyperlight_guest.h"
// Included from hyperlight_libc/third_party/picolibc
#include "stdint.h"
#include "string.h"
#include "stdlib.h"
#include "assert.h"
#include "stdio.h"
#include "errno.h"
#include "time.h"
#include "unistd.h"

#define GUEST_SCRATCH_SIZE (0x40000) // default scratch size
#define MAX_BUFFER_SIZE (1024)

#define printf_f(fmt, ...)                          \
  ({                                                \
    int _r = printf(fmt, ##__VA_ARGS__);            \
    fflush(stdout);                                 \
    _r;                                             \
  })

static char big_array[1024 * 1024] = {0};

const char *echo(const char *str) { return str; }

float echo_float(float f) { return f; }

double echo_double(double d) { return d; }

int next_random(void) { return rand(); }

long next_random_long(void) { return random(); }

const char *next_arc4random(void) {
  unsigned char bytes[32];
  static char encoded[65];
  const char *hex = "0123456789abcdef";
  uint32_t word = arc4random();
  memcpy(bytes, &word, sizeof(word));
  arc4random_buf(bytes + sizeof(word), sizeof(bytes) - sizeof(word));
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    encoded[2 * i] = hex[bytes[i] >> 4];
    encoded[2 * i + 1] = hex[bytes[i] & 15];
  }
  encoded[64] = '\0';
  return encoded;
}

extern void arc4random_abort(void);

int check_arc4random_abort(void) {
  arc4random_abort();
  assert(0);
  return 0;
}

hl_ReturnValue *set_byte_array_to_zero(const hl_FunctionCall* params) {
  hl_Vec input = params->parameters[0].value.VecBytes;
  uint8_t *x = malloc(input.len);
  for (uintptr_t i = 0; i < input.len; i++) {
    x[i] = 0;
  }
  return hl_result_from_Bytes(x, input.len);
}

hl_ReturnValue *string_bytes(const hl_FunctionCall *params) {
  hl_String s = params->parameters[0].value.String;
  return hl_result_from_Bytes((const uint8_t *)s.data, s.len + 1);
}

int print_output(const char *message) {
  int res = printf_f("%s", message);
  return res;
}

int check_libc_stubs(void) {
  assert(write(1, NULL, 0) == 0);
  assert(write(2, NULL, 0) == 0);
  assert(write(1, NULL, 1) == -1 && errno == EINVAL);
  assert(write(-1, "", 0) == -1 && errno == EBADF);

  struct timespec before, after;
  assert(clock_gettime(CLOCK_MONOTONIC, &before) == 0);
  assert(clock_gettime(CLOCK_MONOTONIC, &after) == 0);
  assert(after.tv_sec == before.tv_sec + 1);
  assert(before.tv_nsec == 0 && after.tv_nsec == 0);
  assert(clock_gettime(CLOCK_REALTIME, &after) == 0);
  assert(clock_gettime(CLOCK_MONOTONIC, NULL) == -1 && errno == EINVAL);
  assert(clock_gettime(-1, &after) == -1 && errno == EINVAL);
  return 0;
}

extern bool hyperlight_has_hardware_entropy(void);

bool has_hardware_entropy(void) {
  return hyperlight_has_hardware_entropy();
}

bool check_getentropy(void) {
  unsigned char bytes[258];
  memset(bytes, 0xab, sizeof(bytes));
  assert(getentropy(NULL, 0) == 0);
  assert(getentropy(NULL, 1) == -1 && errno == EFAULT);
  assert(getentropy(bytes, 257) == -1 && errno == EIO);
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    assert(bytes[i] == 0xab);
  }

  const size_t lengths[] = {1, 7, 8, 9, 255, 256};
  for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
    memset(bytes, 0xab, sizeof(bytes));
    errno = EINVAL;
    assert(getentropy(bytes + 1, lengths[i]) == 0 && errno == EINVAL);
    assert(bytes[0] == 0xab && bytes[lengths[i] + 1] == 0xab);
  }
  bool changed = false;
  for (size_t i = 1; i <= 256; ++i) {
    changed |= bytes[i] != 0xab;
  }
  assert(changed);
  unsigned char next[256];
  assert(getentropy(next, sizeof(next)) == 0);
  assert(memcmp(bytes + 1, next, sizeof(next)) != 0);
  return true;
}

// Exercise the runtime fallback even when the CPU provides hardware entropy.
extern uint32_t hyperlight_getentropy(unsigned char *buf, size_t len);

int check_host_getentropy(bool expected_success) {
  unsigned char bytes[258];
  memset(bytes, 0xab, sizeof(bytes));
  assert(hyperlight_getentropy(NULL, 0) == 0);
  assert(hyperlight_getentropy(NULL, 1) == EFAULT);
  assert(hyperlight_getentropy(bytes, 257) == EIO);
  assert(hyperlight_getentropy(bytes + 1, 256) == (expected_success ? 0u : (uint32_t)EIO));
  assert(bytes[0] == 0xab && bytes[257] == 0xab);
  bool changed = false;
  for (size_t i = 1; i <= 256; ++i) {
    changed |= bytes[i] != 0xab;
  }
  assert(changed == expected_success);
  return 0;
}

__attribute__((optnone)) 
int stack_allocate(int32_t length) {
  void *buffer = alloca(length);
  (void)buffer;

  return length;
}

__attribute__((optnone)) 
void stack_overflow_helper(int32_t i) {
  if (i == 0) {
    return;
  }
  char nums[16384] = {i};
  (void)nums;

  stack_overflow_helper(i - 1);
}

__attribute__((optnone)) 
int stack_overflow(int32_t i) {
  stack_overflow_helper(i);

  return i;
}

int buffer_overrun(const char *String) {
  char buffer[17];
  (void)buffer;
  int length = strlen(String);

  if (length > 0) {
    strncpy(buffer, String, length);
  }
  int result = (int)(17 - length);

  return result;
}

__attribute__((optnone)) 
int large_var(void) {
  char buffer[GUEST_SCRATCH_SIZE + 1] = {0};
  (void)buffer;

  return GUEST_SCRATCH_SIZE;
}

int small_var(void) {
  char buffer[1024] = {0};
  (void)buffer;

  return 1024;
}

int call_malloc(int32_t size) {
  void *heap_memory = malloc(size);
  if (NULL == heap_memory) {
    hl_set_error(hl_ErrorCode_GuestError, "Malloc Failed");
  }

  return size;
}

int malloc_and_free(int32_t size) {
  void *heap_memory = malloc(size);
  if (NULL == heap_memory) {
    hl_set_error(hl_ErrorCode_GuestError, "Malloc Failed");
  }

  free(heap_memory);

  return size;
}

int print_two_args(const char *arg1, int32_t arg2) {
  int result = printf_f("Message: arg1:%s arg2:%d.", arg1, arg2);

  return result;
}

int print_three_args(const char *arg1, int32_t arg2, int64_t arg3) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld.", arg1, arg2, arg3);

  return result;
}

 int print_four_args(const char *arg1, int32_t arg2, int64_t arg3,
                        const char *arg4) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s.", arg1, arg2,
                      arg3, arg4);

  return result;
}

 int print_five_args(const char *arg1, int32_t arg2, int64_t arg3,
                        const char *arg4, const char *arg5) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s.", arg1,
                      arg2, arg3, arg4, arg5);

  return result;
}

 int print_six_args(const char *arg1, int32_t arg2, int64_t arg3,
                       const char *arg4, const char *arg5, bool arg6) {
  int result =
      printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s arg6:%s.", arg1,
             arg2, arg3, arg4, arg5, arg6 ? "true" : "false");

  return result;
}

 int print_seven_args(const char *arg1, int32_t arg2, int64_t arg3,
                         const char *arg4, const char *arg5, bool arg6,
                         bool arg7) {
  int result = printf_f(
      "Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s arg6:%s arg7:%s.", arg1,
      arg2, arg3, arg4, arg5, arg6 ? "true" : "false", arg7 ? "true" : "false");

  return result;
}

 int print_eight_args(const char *arg1, int32_t arg2, int64_t arg3,
                         const char *arg4, const char *arg5, bool arg6,
                         bool arg7, uint32_t arg8) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s "
                      "arg6:%s arg7:%s arg8:%d.",
                      arg1, arg2, arg3, arg4, arg5, arg6 ? "true" : "false",
                      arg7 ? "true" : "false", arg8);

  return result;
}

 int print_nine_args(const char *arg1, int32_t arg2, int64_t arg3,
                        const char *arg4, const char *arg5, bool arg6,
                        bool arg7, uint32_t arg8, uint64_t arg9) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s "
                      "arg6:%s arg7:%s arg8:%d arg9:%lu.",
                      arg1, arg2, arg3, arg4, arg5, arg6 ? "true" : "false",
                      arg7 ? "true" : "false", arg8, arg9);

  return result;
}

 int print_ten_args(const char *arg1, int32_t arg2, int64_t arg3,
                       const char *arg4, const char *arg5, bool arg6, bool arg7,
                       uint32_t arg8, uint64_t arg9, int32_t arg10) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s "
                      "arg6:%s arg7:%s arg8:%d arg9:%lu arg10:%d.",
                      arg1, arg2, arg3, arg4, arg5, arg6 ? "true" : "false",
                      arg7 ? "true" : "false", arg8, arg9, arg10);

  return result;
}

 int print_eleven_args(const char *arg1, int32_t arg2, int64_t arg3,
                          const char *arg4, const char *arg5, bool arg6,
                          bool arg7, uint32_t arg8, uint64_t arg9,
                          int32_t arg10, float arg11) {
  int result = printf_f("Message: arg1:%s arg2:%d arg3:%ld arg4:%s arg5:%s "
                      "arg6:%s arg7:%s arg8:%d arg9:%lu arg10:%d arg11:%.3f.",
                      arg1, arg2, arg3, arg4, arg5, arg6 ? "true" : "false",
                      arg7 ? "true" : "false", arg8, arg9, arg10, arg11);

  return result;
}

int set_static(void) {
  int length = sizeof(big_array);
  for (int l = 0; l < length; l++) {
    big_array[l] = l;
  }
  return length;
}

hl_ReturnValue *get_size_prefixed_buffer(const hl_FunctionCall* params) {
  hl_Vec input = params->parameters[0].value.VecBytes;
  return hl_result_from_Bytes(input.data, input.len);
}

int guest_abort_with_code(int32_t code) {
  hl_abort_with_code(code);
  return -1;
}

int guest_abort_with_msg(int32_t code, const char *message) {
  hl_abort_with_code_and_message(code, message);
  return -1;
}

int execute_on_stack(void) {
  uint8_t hlt = 0xF4;
  ((void (*)()) & hlt)();
  return -1;
}

int log_message(const char *message, int64_t level) {
  LOG((hl_Level)level, message);
  return -1;
}

hl_ReturnValue *twenty_four_k_in_eight_k_out(const hl_FunctionCall* params) {
  hl_Vec input = params->parameters[0].value.VecBytes;
  assert(input.len == 24 * 1024);
  return hl_result_from_Bytes(input.data, 8 * 1024);
}

int guest_function(const char *from_host) {
  char guest_message[256] = "Hello from GuestFunction1, ";
  int len = strlen(from_host);
  strncat(guest_message, from_host, len);

  hl_Parameter params = {.tag = hl_ValueType_String,
                         .value = {.String = {.data = guest_message,
                                              .len = strlen(guest_message)}}};
  const hl_FunctionCall host_call = {.function_name = "HostMethod1",
                                     .parameters = &params,
                                     .parameters_len = 1,
                                     .return_type = hl_ValueType_Int};
  hl_call_host_function(&host_call);
  hl_get_host_return_value_as_Int();

  return 0;
}

bool guest_fn_checks_if_host_returns_bool_value(int32_t a, int32_t b) {
  hl_Parameter params[2];

  params[0].tag = hl_ValueType_Int;
  params[0].value.Int = a;

  params[1].tag = hl_ValueType_Int;
  params[1].value.Int = b;

  const hl_FunctionCall host_call = {.function_name = "HostBool",
                                     .parameters = params,
                                     .parameters_len = 2,
                                     .return_type = hl_ValueType_Bool
                                    };
  hl_call_host_function(&host_call);                                 
  return hl_get_host_return_value_as_Bool();
}

float guest_fn_checks_if_host_returns_float_value(float a, float b) {
  hl_Parameter params[2];

  params[0].tag = hl_ValueType_Float;
  params[0].value.Float = a;

  params[1].tag = hl_ValueType_Float;
  params[1].value.Float = b;

  const hl_FunctionCall host_call = {.function_name = "HostAddFloat",
                                     .parameters = params,
                                     .parameters_len = 2,
                                     .return_type = hl_ValueType_Float
                                    };
  hl_call_host_function(&host_call); 
  return hl_get_host_return_value_as_Float();
}

double guest_fn_checks_if_host_returns_double_value(double a, double b) {
  hl_Parameter params[2];

  params[0].tag = hl_ValueType_Double;
  params[0].value.Double = a;

  params[1].tag = hl_ValueType_Double;
  params[1].value.Double = b;

  const hl_FunctionCall host_call = {.function_name = "HostAddDouble",
                                     .parameters = params,
                                     .parameters_len = 2,
                                     .return_type = hl_ValueType_Double
                                    };
  hl_call_host_function(&host_call); 
  return hl_get_host_return_value_as_Double();
}

const char* guest_fn_checks_if_host_returns_string_value() {
  char guest_message[256] = "Guest Function";
  hl_Parameter params;

  params.tag = hl_ValueType_String;
  params.value.String.data = guest_message;
  params.value.String.len = strlen(guest_message);

  const hl_FunctionCall host_call = {.function_name = "HostAddStrings",
                                     .parameters = &params,
                                     .parameters_len = 1,
                                     .return_type = hl_ValueType_String
                                    };
  hl_call_host_function(&host_call); 
  return hl_get_host_return_value_as_String();
}

hl_ReturnValue *round_trip_host_byte_chunks(const hl_FunctionCall *params) {
  hl_ByteChunks input = params->parameters[0].value.ByteChunks;
  assert(input.count > 1);

  for (uintptr_t i = 0; i < input.count; i++) {
    assert(input.chunks[i].data != NULL || input.chunks[i].len == 0);
  }

  hl_Parameter host_param = {
      .tag = hl_ValueType_ByteChunks,
      .value = {.ByteChunks = input},
  };

  const hl_FunctionCall host_call = {
      .function_name = "HostEchoByteChunks",
      .parameters = &host_param,
      .parameters_len = 1,
      .return_type = hl_ValueType_ByteChunks,
  };
  hl_call_host_function(&host_call);

  hl_ByteChunks *output = hl_get_host_return_value_as_ByteChunks();
  assert(output != NULL);
  assert(output->count > 1);

  hl_ReturnValue *result = hl_result_from_ByteChunks(*output);
  hl_free_byte_chunks(output);
  return result;
}

// Host return handles own their chunks until hl_free_byte_chunks.
static hl_ByteChunks *retained_host_chunks = NULL;

static int32_t byte_chunks_len(const hl_ByteChunks *value) {
  uintptr_t len = 0;

  if (value != NULL) {
    for (uintptr_t i = 0; i < value->count; i++) {
      len += value->chunks[i].len;
    }
  }

  assert(len <= INT32_MAX);
  return (int32_t)len;
}

hl_ReturnValue *retain_host_byte_chunks(const hl_FunctionCall *params) {
  const hl_FunctionCall host_call = {
      .function_name = "HostEchoByteChunks",
      .parameters = params->parameters,
      .parameters_len = 1,
      .return_type = hl_ValueType_ByteChunks,
  };
  hl_call_host_function(&host_call);

  hl_ByteChunks *output = hl_get_host_return_value_as_ByteChunks();
  assert(output != NULL);
  hl_free_byte_chunks(retained_host_chunks);
  retained_host_chunks = output;
  return hl_result_from_Int(byte_chunks_len(output));
}

hl_ReturnValue *read_retained_host_byte_chunks(const hl_FunctionCall *params) {
  (void)params;

  if (retained_host_chunks == NULL) {
    return hl_result_from_ByteChunks((hl_ByteChunks){0});
  }

  return hl_result_from_ByteChunks(*retained_host_chunks);
}

hl_ReturnValue *release_host_byte_chunks(const hl_FunctionCall *params) {
  (void)params;
  int32_t len = byte_chunks_len(retained_host_chunks);
  hl_free_byte_chunks(retained_host_chunks);
  retained_host_chunks = NULL;
  return hl_result_from_Int(len);
}

hl_ReturnValue *return_null(const hl_FunctionCall *params) {
  (void)params;
  return NULL;
}

hl_ReturnValue *return_null_with_error(const hl_FunctionCall *params) {
  (void)params;
  hl_set_error(hl_ErrorCode_GuestError, "C registered error");
  return NULL;
}

hl_ReturnValue *return_value_with_error(const hl_FunctionCall *params) {
  (void)params;
  hl_set_error(hl_ErrorCode_GuestError, "C registered error");
  return hl_result_from_Bytes((const uint8_t *)big_array, 16 * 1024);
}

hl_ReturnValue *stash_host_return_and_error(const hl_FunctionCall *params) {
  (void)params;
  const hl_FunctionCall host_call = {
      .function_name = "HostInt",
      .parameters = NULL,
      .parameters_len = 0,
      .return_type = hl_ValueType_Int,
  };
  hl_call_host_function(&host_call);
  hl_set_error(hl_ErrorCode_GuestError, "C dispatch error");
  return NULL;
}

int read_stashed_host_return(void) {
  return hl_get_host_return_value_as_Int();
}

static void post_host_records(int32_t count) {
  for (int32_t i = 0; i < count; i++) {
    hl_Parameter param = {.tag = hl_ValueType_Int, .value = {.Int = i}};
    const hl_FunctionCall call = {.function_name = "HostRecord",
                                  .parameters = &param,
                                  .parameters_len = 1,
                                  .return_type = hl_ValueType_Void};
    hl_post_host_function(&call);
  }
}

hl_ReturnValue *post_host_calls(const hl_FunctionCall *function_call) {
  post_host_records(function_call->parameters[0].value.Int);
  return hl_result_from_Void();
}

int post_host_calls_then_call_host(int count) {
  post_host_records(count);

  hl_Parameter param = {.tag = hl_ValueType_Int, .value = {.Int = count}};
  const hl_FunctionCall call = {.function_name = "HostRecord",
                                .parameters = &param,
                                .parameters_len = 1,
                                .return_type = hl_ValueType_Int};
  hl_call_host_function(&call);
  return hl_get_host_return_value_as_Int();
}

HYPERLIGHT_WRAP_FUNCTION(guest_fn_checks_if_host_returns_float_value, Float, 2, Float, Float)
HYPERLIGHT_WRAP_FUNCTION(guest_fn_checks_if_host_returns_double_value, Double, 2, Double, Double)
HYPERLIGHT_WRAP_FUNCTION(guest_fn_checks_if_host_returns_string_value, String, 0)
HYPERLIGHT_WRAP_FUNCTION(guest_fn_checks_if_host_returns_bool_value, Bool, 2, Int, Int)
HYPERLIGHT_WRAP_FUNCTION(echo, String, 1, String)
// HYPERLIGHT_WRAP_FUNCTION(set_byte_array_to_zero, 1, VecBytes) is not valid for functions that return VecBytes
HYPERLIGHT_WRAP_FUNCTION(guest_function, Int, 1, String)
HYPERLIGHT_WRAP_FUNCTION(print_output, Int, 1, String)
HYPERLIGHT_WRAP_FUNCTION(check_libc_stubs, Int, 0)
HYPERLIGHT_WRAP_FUNCTION(has_hardware_entropy, Bool, 0)
HYPERLIGHT_WRAP_FUNCTION(check_getentropy, Bool, 0)
HYPERLIGHT_WRAP_FUNCTION(next_arc4random, String, 0)
HYPERLIGHT_WRAP_FUNCTION(check_arc4random_abort, Int, 0)
HYPERLIGHT_WRAP_FUNCTION(check_host_getentropy, Int, 1, Bool)
HYPERLIGHT_WRAP_FUNCTION(stack_allocate, Int, 1, Int)
HYPERLIGHT_WRAP_FUNCTION(stack_overflow, Int, 1, Int)
HYPERLIGHT_WRAP_FUNCTION(buffer_overrun, Int, 1, String)
HYPERLIGHT_WRAP_FUNCTION(large_var, Int, 0)
HYPERLIGHT_WRAP_FUNCTION(small_var, Int, 0) 
HYPERLIGHT_WRAP_FUNCTION(call_malloc, Int, 1, Int)
HYPERLIGHT_WRAP_FUNCTION(malloc_and_free, Int, 1, Int)
HYPERLIGHT_WRAP_FUNCTION(print_two_args, Int, 2, String, Int)
HYPERLIGHT_WRAP_FUNCTION(print_three_args, Int, 3, String, Int, Long)
HYPERLIGHT_WRAP_FUNCTION(print_four_args, Int, 4, String, Int, Long, String)
HYPERLIGHT_WRAP_FUNCTION(print_five_args, Int, 5, String, Int, Long, String, String)
HYPERLIGHT_WRAP_FUNCTION(print_six_args, Int, 6, String, Int, Long, String, String, Bool)
HYPERLIGHT_WRAP_FUNCTION(print_seven_args, Int, 7, String, Int, Long, String, String, Bool, Bool)
HYPERLIGHT_WRAP_FUNCTION(print_eight_args, Int, 8, String, Int, Long, String, String, Bool, Bool, UInt)
HYPERLIGHT_WRAP_FUNCTION(print_nine_args, Int, 9, String, Int, Long, String, String, Bool, Bool, UInt, ULong)
HYPERLIGHT_WRAP_FUNCTION(print_ten_args, Int, 10, String, Int, Long, String, String, Bool, Bool, UInt, ULong, Int)
HYPERLIGHT_WRAP_FUNCTION(print_eleven_args, Int, 11, String, Int, Long, String, String, Bool, Bool, UInt, ULong, Int, Float)
HYPERLIGHT_WRAP_FUNCTION(echo_float, Float, 1, Float)
HYPERLIGHT_WRAP_FUNCTION(echo_double, Double, 1, Double)
HYPERLIGHT_WRAP_FUNCTION(next_random, Int, 0)
HYPERLIGHT_WRAP_FUNCTION(next_random_long, Long, 0)
HYPERLIGHT_WRAP_FUNCTION(set_static, Int, 0)
// HYPERLIGHT_WRAP_FUNCTION(get_size_prefixed_buffer, Int, 1, VecBytes) is not valid for functions that return VecBytes
HYPERLIGHT_WRAP_FUNCTION(guest_abort_with_msg, Int, 2, Int, String)
HYPERLIGHT_WRAP_FUNCTION(guest_abort_with_code, Int, 1, Int)
HYPERLIGHT_WRAP_FUNCTION(execute_on_stack, Int, 0)
HYPERLIGHT_WRAP_FUNCTION(log_message, Int, 2, String, Long)
// HYPERLIGHT_WRAP_FUNCTION(twenty_four_k_in_eight_k_out, VecBytes, 1, VecBytes) is not valid for functions that return VecBytes
HYPERLIGHT_WRAP_FUNCTION(read_stashed_host_return, Int, 0)
HYPERLIGHT_WRAP_FUNCTION(post_host_calls_then_call_host, Int, 1, Int)

void hyperlight_main(void)
{
    HYPERLIGHT_REGISTER_FUNCTION("GuestRetrievesFloatValue", guest_fn_checks_if_host_returns_float_value);
    HYPERLIGHT_REGISTER_FUNCTION("GuestRetrievesDoubleValue", guest_fn_checks_if_host_returns_double_value);
    HYPERLIGHT_REGISTER_FUNCTION("GuestRetrievesStringValue", guest_fn_checks_if_host_returns_string_value);
    HYPERLIGHT_REGISTER_FUNCTION("GuestRetrievesBoolValue", guest_fn_checks_if_host_returns_bool_value);
    HYPERLIGHT_REGISTER_FUNCTION("Echo", echo);
    // HYPERLIGHT_REGISTER_FUNCTION macro does not work for functions that return VecBytes,
    // so we use hl_register_function_definition directly
    hl_register_function_definition("SetByteArrayToZero", set_byte_array_to_zero, 1, (hl_ValueType[]){hl_ValueType_VecBytes}, hl_ValueType_VecBytes);
    hl_register_function_definition("StringBytes", string_bytes, 1, (hl_ValueType[]){hl_ValueType_String}, hl_ValueType_VecBytes);
    HYPERLIGHT_REGISTER_FUNCTION("GuestMethod1", guest_function);
    HYPERLIGHT_REGISTER_FUNCTION("PrintOutput", print_output);
    HYPERLIGHT_REGISTER_FUNCTION("CheckLibcStubs", check_libc_stubs);
    HYPERLIGHT_REGISTER_FUNCTION("HasHardwareEntropy", has_hardware_entropy);
    HYPERLIGHT_REGISTER_FUNCTION("CheckGetentropy", check_getentropy);
    HYPERLIGHT_REGISTER_FUNCTION("NextArc4random", next_arc4random);
    HYPERLIGHT_REGISTER_FUNCTION("CheckArc4randomAbort", check_arc4random_abort);
    HYPERLIGHT_REGISTER_FUNCTION("CheckHostGetentropy", check_host_getentropy);
    HYPERLIGHT_REGISTER_FUNCTION("StackAllocate", stack_allocate);
    HYPERLIGHT_REGISTER_FUNCTION("StackOverflow", stack_overflow);
    HYPERLIGHT_REGISTER_FUNCTION("BufferOverrun", buffer_overrun);
    HYPERLIGHT_REGISTER_FUNCTION("LargeVar", large_var);
    HYPERLIGHT_REGISTER_FUNCTION("SmallVar", small_var);
    HYPERLIGHT_REGISTER_FUNCTION("CallMalloc", call_malloc);
    HYPERLIGHT_REGISTER_FUNCTION("MallocAndFree", malloc_and_free);
    HYPERLIGHT_REGISTER_FUNCTION("PrintTwoArgs", print_two_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintThreeArgs", print_three_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintFourArgs", print_four_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintFiveArgs", print_five_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintSixArgs", print_six_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintSevenArgs", print_seven_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintEightArgs", print_eight_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintNineArgs", print_nine_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintTenArgs", print_ten_args);
    HYPERLIGHT_REGISTER_FUNCTION("PrintElevenArgs", print_eleven_args);
    HYPERLIGHT_REGISTER_FUNCTION("EchoFloat", echo_float);
    HYPERLIGHT_REGISTER_FUNCTION("EchoDouble", echo_double);
    HYPERLIGHT_REGISTER_FUNCTION("NextRandom", next_random);
    HYPERLIGHT_REGISTER_FUNCTION("NextRandomLong", next_random_long);
    HYPERLIGHT_REGISTER_FUNCTION("SetStatic", set_static);
    // HYPERLIGHT_REGISTER_FUNCTION macro does not work for functions that return VecBytes,
    // so we use hl_register_function_definition directly
    hl_register_function_definition("GetSizePrefixedBuffer", get_size_prefixed_buffer, 1, (hl_ValueType[]){hl_ValueType_VecBytes}, hl_ValueType_VecBytes);
    HYPERLIGHT_REGISTER_FUNCTION("GuestAbortWithCode", guest_abort_with_code);
    HYPERLIGHT_REGISTER_FUNCTION("GuestAbortWithMessage", guest_abort_with_msg);
    HYPERLIGHT_REGISTER_FUNCTION("ExecuteOnStack", execute_on_stack);
    HYPERLIGHT_REGISTER_FUNCTION("LogMessage", log_message);
    // HYPERLIGHT_REGISTER_FUNCTION macro does not work for functions that return VecBytes,
    // so we use hl_register_function_definition directly
    hl_register_function_definition("24K_in_8K_out", twenty_four_k_in_eight_k_out, 1, (hl_ValueType[]){hl_ValueType_VecBytes}, hl_ValueType_VecBytes);
    hl_register_function_definition("RoundTripHostByteChunks", round_trip_host_byte_chunks, 1, (hl_ValueType[]){hl_ValueType_ByteChunks}, hl_ValueType_ByteChunks);
    hl_register_function_definition("RetainHostByteChunks", retain_host_byte_chunks, 1, (hl_ValueType[]){hl_ValueType_ByteChunks}, hl_ValueType_Int);
    hl_register_function_definition("ReadRetainedHostByteChunks", read_retained_host_byte_chunks, 0, (hl_ValueType[]){0}, hl_ValueType_ByteChunks);
    hl_register_function_definition("ReleaseHostByteChunks", release_host_byte_chunks, 0, (hl_ValueType[]){0}, hl_ValueType_Int);
    hl_register_function_definition("ReturnNull", return_null, 0, (hl_ValueType[]){0}, hl_ValueType_Void);
    hl_register_function_definition("ReturnNullWithError", return_null_with_error, 0, (hl_ValueType[]){0}, hl_ValueType_Void);
    hl_register_function_definition("ReturnValueWithError", return_value_with_error, 0, (hl_ValueType[]){0}, hl_ValueType_VecBytes);
    hl_register_function_definition("StashHostReturnAndError", stash_host_return_and_error, 0, (hl_ValueType[]){0}, hl_ValueType_Void);
    HYPERLIGHT_REGISTER_FUNCTION("ReadStashedHostReturn", read_stashed_host_return);
    hl_register_function_definition("PostHostCalls", post_host_calls, 1, (hl_ValueType[]){hl_ValueType_Int}, hl_ValueType_Void);
    HYPERLIGHT_REGISTER_FUNCTION("PostHostCallsThenCallHost", post_host_calls_then_call_host);
}

// This dispatch function is only used when the host dispatches a guest function
// call but there is no registered guest function with the given name.
hl_ReturnValue *c_guest_dispatch_function(const hl_FunctionCall *function_call) {
  const char *func_name = function_call->function_name;
  if (strcmp(func_name, "ThisIsNotARealFunctionButTheNameIsImportant") == 0) {
    // TODO DO A LOG HERE
    // This is a special case for test `custom_guest_dispatch_is_working`.
    return hl_result_from_Int(99);
  }

  if (strcmp(func_name, "FallbackNullWithError") == 0) {
    hl_set_error(hl_ErrorCode_GuestError, "C fallback error");
    return NULL;
  }

  if (strcmp(func_name, "FallbackValueWithError") == 0) {
    hl_set_error(hl_ErrorCode_GuestError, "C fallback error");
    return hl_result_from_Bytes((const uint8_t *)big_array, 16 * 1024);
  }

  return NULL;
}
