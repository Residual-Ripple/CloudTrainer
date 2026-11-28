// =============================================================================
//  CloudTrainer - NetClean.h
//  ---------------------------------------------------------------------------
//  主动清理厂商下发的 WFP 过滤器（网络使用限制的“已生效”那部分）。
//
//  为什么需要它：设备层的 CreateFile/DeviceIoControl 拦截只能挡住**新的**下发。
//  如果过滤器在工具启动前就已经装进内核，拦是拦不住的 —— 那时只能事后删。
//  这部分思路参考 LtsTrainer（lxtctrainer）的 NetGuard，重新实现：
//    * 动态加载 fwpuclnt.dll，不新增链接依赖；
//    * 只按“厂商特征名”匹配，且显式排除 Windows 防火墙自身的 provider；
//    * 提供 dry-run（只统计不删），供 --netprobe 使用。
// =============================================================================
#pragma once
#include <string>

namespace ct {

struct NetCleanResult {
    bool ran = false;          // 引擎是否成功打开
    int  matched = 0;          // 命中（dry-run 时）或删除（执行时）的过滤器数
    int  subLayers = 0;        // 命中的子层数
    bool serviceStopped = false;
    std::wstring detail;       // 命中项的简短列表，便于日志排查
};

// dryRun = true：只统计，不删除。需要管理员权限才能枚举。
NetCleanResult NetCleanVendorFilters(bool dryRun, bool stopService);

} // namespace ct
