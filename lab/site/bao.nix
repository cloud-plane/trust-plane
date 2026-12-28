# SPDX-License-Identifier: Apache-2.0
#
# What this site adds to the OpenBao configuration that `lib.mkBaoConfig`
# derives from the fleet. A change of what OpenBao holds starts here: see
# "Change the OpenBao configuration" in the lab's day-2 page.
{
  policies.site-health = ''
    path "sys/health" { capabilities = ["read"] }
  '';
  why."sys/policies/acl/site-health" = "the example of a policy the site adds";
}
