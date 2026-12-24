# dynarmic-sys

[English](#english) | [中文](#中文)

## English

Rust bindings for the [Dynarmic](https://github.com/lioncash/dynarmic) ARM dynamic recompiler.

This version includes Windows MSVC build fixes and runtime compatibility fixes
merged from [Mythrax-ZS/dynarmic-sys](https://github.com/Mythrax-ZS/dynarmic-sys):
MSVC link directives for bundled externals, a Windows `mman` shim update,
`TPIDRRO_EL0` read/write support, `emu_start` overflow handling, and wider
AArch64 page-table coverage.

### Credits

- **Original Project**: [Dynarmic](https://github.com/lioncash/dynarmic) by [lioncash](https://github.com/lioncash)
- **Initial Implementation Reference**: [rnidbg](https://github.com/fuqiuluo/rnidbg) by [fuqiuluo](https://github.com/fuqiuluo)
- **Maintainer**: [wyourname](https://github.com/wyourname/dynarmic-sys)
- **Windows Compatibility Fixes**: [Mythrax-ZS](https://github.com/Mythrax-ZS/dynarmic-sys)

### Features

- High-level safe(r) wrapper for ARM32 and ARM64 emulation.
- Integrated C++ source (vendored) for easier building.
- Custom memory mapping, inline page-table read/write protection, and ranged memory/code hooks.
- SVC, mapped/unmapped memory callbacks, single-step (`emu_step`), execution tick budgets, and A64/A32 SIMD/VFP register accessors.

### Usage

Add this to your `Cargo.toml`:

```toml
[dependencies]
dynarmic-sys = { version = "0.2.0" }
```

### Related Projects

- **[droidemu-cpu](https://github.com/wyourname/droidemu-cpu)** ([crates.io](https://crates.io/crates/droidemu-cpu)) — A pure-Rust, 3-tier ARM32/Thumb + AArch64 CPU execution engine (single-step interpreter + cached block interpreter + custom zero-dependency x86-64 JIT) by the same author. Requires no C++/CMake toolchain, supports fine-grained memory/code hooks, single-stepping, and memory-epoch coherence, and serves as a pure-Rust alternative to Dynarmic/Unicorn.

---

## 中文

[Dynarmic](https://github.com/lioncash/dynarmic) ARM 动态重编译器的 Rust 绑定。

此版本合并了来自 [Mythrax-ZS/dynarmic-sys](https://github.com/Mythrax-ZS/dynarmic-sys)
的 Windows MSVC 构建和运行兼容性修复：MSVC bundled externals 链接指令、
Windows `mman` shim 更新、`TPIDRRO_EL0` 读写支持、`emu_start` 溢出处理以及
更大的 AArch64 页表覆盖范围。

### 致谢与出处

- **原始项目**: [Dynarmic](https://github.com/lioncash/dynarmic) - 作者 [lioncash](https://github.com/lioncash)
- **初始实现参考**: [rnidbg](https://github.com/fuqiuluo/rnidbg) - 作者 [fuqiuluo](https://github.com/fuqiuluo)
- **维护者**: [wyourname](https://github.com/wyourname/dynarmic-sys)
- **Windows 兼容性修复**: [Mythrax-ZS](https://github.com/Mythrax-ZS/dynarmic-sys)

### 特性

- 针对 ARM32 和 ARM64 模拟的高层安全封装。
- 集成 C++ 源码（内置），简化编译流程。
- 支持自定义内存映射、页表内联读写权限检查以及范围化内存/代码 Hook。
- 支持 SVC、已映射/未映射内存访问回调、单步执行（`emu_step`）、执行配额以及 A64/A32 SIMD/VFP 寄存器读写。

### 使用方法

在 `Cargo.toml` 中添加：

```toml
[dependencies]
dynarmic-sys = { version = "0.2.0" }
```

### 同类型项目推荐

- **[droidemu-cpu](https://github.com/wyourname/droidemu-cpu)**（[crates.io](https://crates.io/crates/droidemu-cpu)）— 同作者开发的纯 Rust 三层架构 ARM32/Thumb + AArch64 CPU 执行引擎（单步解释器 + 缓存块解释器 + 零外部依赖的自研 x86-64 JIT）。无需 C++/CMake 编译工具链，原生支持细粒度内存/代码 Hook、单步执行与内存 epoch 一致性，可作为 Dynarmic / Unicorn 的纯 Rust 替代方案。

---

## Example / 示例

Check the `examples/` directory for a basic ARM64 emulation demo.
查看 `examples/` 目录获取基础的 ARM64 模拟示例。

```rust
use dynarmic_sys::Dynarmic;

fn main() -> anyhow::Result<()> {
    let emu: Dynarmic<()> = Dynarmic::new();
    // ... see examples/basic_a64.rs for full code
    Ok(())
}
```

## Configuration / 配置

- `DYNARMIC_JIT_SIZE`: Set JIT cache size in MB (default: 64). / 设置 JIT 缓存大小（单位 MB，默认 64）。

## License / 许可证

This project is licensed under the 0BSD license, matching the original Dynarmic project.
本项目采用 0BSD 许可证，与原始 Dynarmic 项目保持一致。
