// Diaphora, a diffing plugin for IDA
// Copyright (c) 2015-2026 Joxean Koret
// Copyright (c) 2026 ClaudeMonkey (C++ port, Claude-Rays/diaphora-ng-idafree)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

// Diaphora-ng - link to the C API of Claude-Rays / Agy-Rays Decompiler
#include "clauderays_link.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace dph
{

typedef int (*api_version_fn_t)(void);
typedef char *(*diff_functions_fn_t)(const char *request_json);
typedef void (*free_fn_t)(char *p);

static int link_version(const wchar_t *dll, const char *ver_sym)
{
  HMODULE h = GetModuleHandleW(dll);
  if ( h == nullptr )
    return -1;
  api_version_fn_t f = (api_version_fn_t)GetProcAddress(h, ver_sym);
  return f != nullptr ? f() : 0;
}

static bool link_diff(const wchar_t *dll, const char *diff_sym, const char *free_sym,
                      const std::string &request_json, std::string *response_json)
{
  HMODULE h = GetModuleHandleW(dll);
  if ( h == nullptr )
    return false;
  diff_functions_fn_t diff = (diff_functions_fn_t)GetProcAddress(h, diff_sym);
  free_fn_t release = (free_fn_t)GetProcAddress(h, free_sym);
  if ( diff == nullptr || release == nullptr )
    return false;
  char *p = diff(request_json.c_str());
  if ( p == nullptr )
    return false;
  *response_json = p;
  release(p);
  return true;
}

int clauderays_link_version()
{
  return link_version(L"clauderays-decompiler.dll", "clauderays_api_version");
}

bool clauderays_link_diff(const std::string &request_json, std::string *response_json)
{
  return link_diff(L"clauderays-decompiler.dll", "clauderays_diff_functions", "clauderays_free",
                   request_json, response_json);
}

int agyrays_link_version()
{
  return link_version(L"agyrays-decompiler.dll", "agyrays_api_version");
}

bool agyrays_link_diff(const std::string &request_json, std::string *response_json)
{
  return link_diff(L"agyrays-decompiler.dll", "agyrays_diff_functions", "agyrays_free",
                   request_json, response_json);
}

} // namespace dph
