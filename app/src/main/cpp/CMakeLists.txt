cmake_minimum_required(VERSION 3.22.1)

project(libchecker_native)

add_library(
  apkcheckpack
  SHARED
  apk_check_pack.cpp
)

find_library(log-lib log)
find_library(z-lib z)

target_compile_features(apkcheckpack PRIVATE cxx_std_17)

target_link_libraries(
  apkcheckpack
  ${log-lib}
  ${z-lib}
)
