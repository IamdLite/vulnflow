/**
 * @name Library API value built into SQL
 * @description A value passed to a public function is built into an SQL query.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.8
 * @precision medium
 * @id vulnflow/py/library-sql-injection
 * @tags security external/cwe/cwe-089 library-mode
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.security.dataflow.SqlInjectionCustomizations
import VulnFlowLibrary

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n instanceof LibraryApiParameter and not contractParameter(n, "sql")
  }

  predicate isSink(DataFlow::Node n) { n instanceof SqlInjection::Sink }

  predicate isBarrier(DataFlow::Node n) { n instanceof SqlInjection::Sanitizer }
}

module Flow = TaintTracking::Global<Config>;

import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Library API value built into SQL: depends on $@, a parameter of the public API.",
  source.getNode(), "'" + source.getNode().(LibraryApiParameter).getName() + "'"
