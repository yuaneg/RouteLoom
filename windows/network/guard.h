#pragma once
#include "service/platform.h"
#include "lease.h"
#include "routes.h"
class RouteGuard {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    bool disabled = false;
    bool start();

  public:
    ~RouteGuard() {
        if (pipe != INVALID_HANDLE_VALUE)
            CloseHandle(pipe);
    }
    void drop(unsigned index, Ip local);
    bool refine(Prefix target, const vector<Prefix> &grants, const vector<SystemRoute> &table, Ip local,
                Ip peer, unsigned index);
};
