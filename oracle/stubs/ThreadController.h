#pragma once
#include "Thread.h"
class ThreadController : public Thread {
  public:
    void add(Thread *) {}
    void run() override {}
};
