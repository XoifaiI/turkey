cmake_minimum_required(VERSION 3.16)
project(turkey_ct_trace C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(DynamoRIO REQUIRED)

add_library(ct_trace SHARED dr_ct_trace.c)
configure_DynamoRIO_client(ct_trace)
use_DynamoRIO_extension(ct_trace drmgr)
use_DynamoRIO_extension(ct_trace drreg)
use_DynamoRIO_extension(ct_trace drutil)
use_DynamoRIO_extension(ct_trace drwrap)
use_DynamoRIO_extension(ct_trace drx)

# Keep hot clean-call callbacks strictly in GPRs so `save_fpstate = false` never touches XMM/YMM/ZMM/opmask.
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(ct_trace PRIVATE -O2 -Wall -Wextra -Werror -mno-sse -mno-mmx)
endif()
