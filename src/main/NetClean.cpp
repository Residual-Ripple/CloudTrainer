#include "NetClean.h"

#include <windows.h>
#include <fwpmu.h>
#include <vector>

namespace ct {
namespace {

typedef DWORD(WINAPI* PFN_EngineOpen)(const wchar_t*, DWORD, void*, const FWPM_SESSION0*, HANDLE*);
typedef DWORD(WINAPI* PFN_EngineClose)(HANDLE);
typedef DWORD(WINAPI* PFN_FreeMemory)(void**);

typedef DWORD(WINAPI* PFN_ProvEnumCreate)(HANDLE, const FWPM_PROVIDER_ENUM_TEMPLATE0*, HANDLE*);
typedef DWORD(WINAPI* PFN_ProvEnum)(HANDLE, HANDLE, UINT32, FWPM_PROVIDER0***, UINT32*);
typedef DWORD(WINAPI* PFN_EnumDestroy)(HANDLE, HANDLE);

typedef DWORD(WINAPI* PFN_SubEnumCreate)(HANDLE, const FWPM_SUBLAYER_ENUM_TEMPLATE0*, HANDLE*);
typedef DWORD(WINAPI* PFN_SubEnum)(HANDLE, HANDLE, UINT32, FWPM_SUBLAYER0***, UINT32*);
typedef DWORD(WINAPI* PFN_SubDelete)(HANDLE, const GUID*);

typedef DWORD(WINAPI* PFN_FilterEnumCreate)(HANDLE, const FWPM_FILTER_ENUM_TEMPLATE0*, HANDLE*);
typedef DWORD(WINAPI* PFN_FilterEnum)(HANDLE, HANDLE, UINT32, FWPM_FILTER0***, UINT32*);
typedef DWORD(WINAPI* PFN_FilterDelete)(HANDLE, UINT64);

bool GuidIn(const std::vector<GUID>& v, const GUID& g) {
    for (const GUID& x : v) {
        if (memcmp(&x, &g, sizeof(GUID)) == 0) return true;
    }
    return false;
}

// 厂商特征名。刻意不用裸 "mmc"（太短，容易撞上无关对象），
// 只匹配 mmcLimit / mmc_ 这类前缀。
bool Has(const std::wstring& t, const wchar_t* k) {
    return t.find(k) != std::wstring::npos;
}

// 厂商特征名。
//
// 这里刻意把 "lenovo" 做成**需要限定词**的弱特征：联想自家的 Vantage / System Update
// 也会往 WFP 里塞带 Lenovo 字样的过滤器，只按 "lenovo" 一刀切会误删系统工具的规则。
// 强特征（inspect / neicloud / wfp-traffic / mmcLimit）可以单独命中。
bool NameHit(const wchar_t* s) {
    if (!s || !*s) return false;
    std::wstring t(s);
    for (wchar_t& c : t) c = static_cast<wchar_t>(towlower(c));

    static const wchar_t* kStrong[] = {
        L"inspect", L"neicloud", L"wfp-traffic", L"mmclimit", L"mmc_",
        L"网络限制", L"课堂网络", L"电子教室",
        nullptr,
    };
    for (int i = 0; kStrong[i]; ++i) {
        if (Has(t, kStrong[i])) return true;
    }

    if (Has(t, L"lenovo") || Has(t, L"联想")) {
        static const wchar_t* kQualifier[] = {
            L"classroom", L"teaching", L"education", L"nei", L"课堂", L"教学",
            nullptr,
        };
        for (int i = 0; kQualifier[i]; ++i) {
            if (Has(t, kQualifier[i])) return true;
        }
    }
    return false;
}

// Windows 自带的 provider 一律不碰：删了它们等于把系统防火墙拆了。
bool IsSystemProvider(const wchar_t* service) {
    if (!service || !*service) return false;
    static const wchar_t* kDeny[] = {
        L"mpssvc", L"BFE", L"WdNisSvc", L"WinDefend", L"MwSsSvc", L"SamSs", nullptr,
    };
    for (int i = 0; kDeny[i]; ++i) {
        if (_wcsicmp(service, kDeny[i]) == 0) return true;
    }
    return false;
}

void AppendDetail(std::wstring* d, const wchar_t* name) {
    if (!d) return;
    if (d->size() > 220) return;
    if (!d->empty()) *d += L", ";
    *d += (name && *name) ? name : L"(未命名)";
}

bool StopInspectService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool stopped = false;
    SC_HANDLE svc = OpenServiceW(scm, L"Inspect", SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS st{};
        if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) stopped = true;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return stopped;
}

} // namespace

NetCleanResult NetCleanVendorFilters(bool dryRun, bool stopService) {
    NetCleanResult r;

    HMODULE lib = LoadLibraryW(L"fwpuclnt.dll");
    if (!lib) {
        r.detail = L"fwpuclnt.dll 加载失败";
        return r;
    }

    auto pOpen          = reinterpret_cast<PFN_EngineOpen>(GetProcAddress(lib, "FwpmEngineOpen0"));
    auto pClose         = reinterpret_cast<PFN_EngineClose>(GetProcAddress(lib, "FwpmEngineClose0"));
    auto pFree          = reinterpret_cast<PFN_FreeMemory>(GetProcAddress(lib, "FwpmFreeMemory0"));
    auto pProvCreate    = reinterpret_cast<PFN_ProvEnumCreate>(GetProcAddress(lib, "FwpmProviderCreateEnumHandle0"));
    auto pProvEnum      = reinterpret_cast<PFN_ProvEnum>(GetProcAddress(lib, "FwpmProviderEnum0"));
    auto pProvDestroy   = reinterpret_cast<PFN_EnumDestroy>(GetProcAddress(lib, "FwpmProviderDestroyEnumHandle0"));
    auto pSubCreate     = reinterpret_cast<PFN_SubEnumCreate>(GetProcAddress(lib, "FwpmSubLayerCreateEnumHandle0"));
    auto pSubEnum       = reinterpret_cast<PFN_SubEnum>(GetProcAddress(lib, "FwpmSubLayerEnum0"));
    auto pSubDestroy    = reinterpret_cast<PFN_EnumDestroy>(GetProcAddress(lib, "FwpmSubLayerDestroyEnumHandle0"));
    auto pSubDelete     = reinterpret_cast<PFN_SubDelete>(GetProcAddress(lib, "FwpmSubLayerDeleteByKey0"));
    auto pFiltCreate    = reinterpret_cast<PFN_FilterEnumCreate>(GetProcAddress(lib, "FwpmFilterCreateEnumHandle0"));
    auto pFiltEnum      = reinterpret_cast<PFN_FilterEnum>(GetProcAddress(lib, "FwpmFilterEnum0"));
    auto pFiltDestroy   = reinterpret_cast<PFN_EnumDestroy>(GetProcAddress(lib, "FwpmFilterDestroyEnumHandle0"));
    auto pFiltDelete    = reinterpret_cast<PFN_FilterDelete>(GetProcAddress(lib, "FwpmFilterDeleteById0"));

    if (!pOpen || !pClose || !pFree || !pProvCreate || !pProvEnum || !pProvDestroy ||
        !pSubCreate || !pSubEnum || !pSubDestroy || !pSubDelete ||
        !pFiltCreate || !pFiltEnum || !pFiltDestroy || !pFiltDelete) {
        r.detail = L"fwpuclnt 导出缺失";
        FreeLibrary(lib);
        return r;
    }

    HANDLE engine = nullptr;
    FWPM_SESSION0 sess{};
    // 10 = RPC_C_AUTHN_WINNT，避免为了一个常量去引 rpc.h
    DWORD rc = pOpen(nullptr, 10, nullptr, &sess, &engine);
    if (rc != ERROR_SUCCESS || !engine) {
        r.detail = L"FwpmEngineOpen0 失败（需要管理员），err=" + std::to_wstring(rc);
        FreeLibrary(lib);
        return r;
    }
    r.ran = true;

    std::vector<GUID> suspectProv;
    std::vector<GUID> suspectSub;

    // 1) provider
    {
        HANDLE hEnum = nullptr;
        if (pProvCreate(engine, nullptr, &hEnum) == ERROR_SUCCESS) {
            FWPM_PROVIDER0** provs = nullptr;
            UINT32 n = 0;
            if (pProvEnum(engine, hEnum, 0xFFFFFFFF, &provs, &n) == ERROR_SUCCESS) {
                for (UINT32 i = 0; i < n; ++i) {
                    FWPM_PROVIDER0* p = provs[i];
                    if (!p) continue;
                    if (IsSystemProvider(p->serviceName)) continue;
                    if (NameHit(p->displayData.name) || NameHit(p->displayData.description) ||
                        NameHit(p->serviceName)) {
                        suspectProv.push_back(p->providerKey);
                    }
                }
                pFree(reinterpret_cast<void**>(&provs));
            }
            pProvDestroy(engine, hEnum);
        }
    }

    // 2) sublayer
    {
        HANDLE hEnum = nullptr;
        if (pSubCreate(engine, nullptr, &hEnum) == ERROR_SUCCESS) {
            FWPM_SUBLAYER0** subs = nullptr;
            UINT32 n = 0;
            if (pSubEnum(engine, hEnum, 0xFFFFFFFF, &subs, &n) == ERROR_SUCCESS) {
                for (UINT32 i = 0; i < n; ++i) {
                    FWPM_SUBLAYER0* s = subs[i];
                    if (!s) continue;
                    const bool byProv = s->providerKey && GuidIn(suspectProv, *s->providerKey);
                    if (byProv || NameHit(s->displayData.name) || NameHit(s->displayData.description)) {
                        suspectSub.push_back(s->subLayerKey);
                        ++r.subLayers;
                    }
                }
                pFree(reinterpret_cast<void**>(&subs));
            }
            pSubDestroy(engine, hEnum);
        }
    }

    // 3) filter
    {
        HANDLE hEnum = nullptr;
        if (pFiltCreate(engine, nullptr, &hEnum) == ERROR_SUCCESS) {
            FWPM_FILTER0** filts = nullptr;
            UINT32 n = 0;
            if (pFiltEnum(engine, hEnum, 0xFFFFFFFF, &filts, &n) == ERROR_SUCCESS) {
                for (UINT32 i = 0; i < n; ++i) {
                    FWPM_FILTER0* f = filts[i];
                    if (!f) continue;
                    bool match = false;
                    if (f->providerKey && GuidIn(suspectProv, *f->providerKey)) match = true;
                    if (GuidIn(suspectSub, f->subLayerKey)) match = true;
                    if (NameHit(f->displayData.name) || NameHit(f->displayData.description)) match = true;
                    if (!match) continue;

                    if (r.matched < 8) AppendDetail(&r.detail, f->displayData.name);
                    if (dryRun) {
                        ++r.matched;
                    } else if (pFiltDelete(engine, f->filterId) == ERROR_SUCCESS) {
                        ++r.matched;
                    }
                }
                pFree(reinterpret_cast<void**>(&filts));
            }
            pFiltDestroy(engine, hEnum);
        }
    }

    // 4) 空掉的子层也一并清掉（被占用时删除会失败，忽略即可）
    if (!dryRun) {
        for (const GUID& g : suspectSub) pSubDelete(engine, &g);
    }

    pClose(engine);
    FreeLibrary(lib);

    if (stopService) r.serviceStopped = StopInspectService();
    return r;
}

} // namespace ct
