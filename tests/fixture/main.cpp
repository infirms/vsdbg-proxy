#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <print>
#include <thread>

static int add(int a, int b) { return a + b; }

int main(int argc, char** argv) {
  const char* env = std::getenv("VSDBG_PROXY_TEST_ENV");
  const char* file_env = std::getenv("VSDBG_PROXY_FILE_ENV");
  int x = add(2, 3);
  int y = x * 2;
  std::println("fixture x={} y={} env={} file={} argc={}", x, y,
               env ? env : "(null)", file_env ? file_env : "(null)", argc);
  std::fflush(stdout);
  if (argc > 1 && std::strcmp(argv[1], "--wait") == 0) {
    std::this_thread::sleep_for(std::chrono::seconds(4));
  }
  if (argc > 1 && std::strcmp(argv[1], "--attach") == 0) {
    std::this_thread::sleep_for(std::chrono::seconds(15));
  }
  return 0;
}
