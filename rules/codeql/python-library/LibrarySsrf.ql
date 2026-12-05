/**
 * @name Library API value used as a request URL
 * @description A value passed to a public function controls an outbound request.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id vulnflow/py/library-ssrf
 * @tags security external/cwe/cwe-918 library-mode
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.security.dataflow.ServerSideRequestForgeryCustomizations
import VulnFlowLibrary

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof LibraryApiParameter and not contractParameter(n, "url")
  }

  predicate isSink(DataFlow::Node n) { n instanceof ServerSideRequestForgery::Sink }

  predicate isBarrier(DataFlow::Node n) { n instanceof ServerSideRequestForgery::Sanitizer }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Library API value used as a request URL: depends on $@, a parameter of the public API.",
  source.getNode(), "'" + source.getNode().(LibraryApiParameter).getName() + "'"
