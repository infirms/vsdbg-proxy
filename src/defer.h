#ifndef VSDBG_PROXY_DEFER_H_
#define VSDBG_PROXY_DEFER_H_

#include <utility>

namespace vsdbg_proxy {

template <typename Callable>
class DeferHolder {
 public:
  explicit DeferHolder(Callable&& callable) noexcept
      : callable_(std::forward<Callable>(callable)) {}
  DeferHolder(const DeferHolder&) = delete;
  DeferHolder& operator=(const DeferHolder&) = delete;
  ~DeferHolder() { callable_(); }

 private:
  Callable callable_;
};

class Defer {
 public:
  template <typename Callable>
  [[nodiscard]] DeferHolder<Callable> operator%(Callable&& callback) const {
    return DeferHolder<Callable>{std::forward<Callable>(callback)};
  }
};

}  // namespace vsdbg_proxy

#define DEFER_CAT_INNER_(a, b) a##b
#define DEFER_CAT_(a, b) DEFER_CAT_INNER_(a, b)
#define defer \
  auto DEFER_CAT_(vsdbg_defer_, __LINE__) = vsdbg_proxy::Defer{} % [&]()

#endif  // VSDBG_PROXY_DEFER_H_
