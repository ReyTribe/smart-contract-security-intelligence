from pathlib import Path
import json


DEFAULT_BUILD_INFO = Path(
    "tests/fixtures/initialization/out/build-info/f989b35905dc1802.json"
)

DEFAULT_TARGET = "src/VulnerableUUPSImplementation.sol"


def load_build_info(build_info_path=None):

    path = Path(
        build_info_path
        or DEFAULT_BUILD_INFO
    )

    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_ast(
    target=DEFAULT_TARGET,
    build_info_path=None,
):

    data = load_build_info(
        build_info_path
    )

    sources = data["output"]["sources"]

    if target not in sources:
        raise ValueError(
            f"Target source not found in build info: {target}"
        )

    return sources[target]["ast"]


def get_contract(ast, contract_name=None):

    contracts = []

    for node in ast.get(
        "nodes",
        []
    ):

        if node.get(
            "nodeType"
        ) != "ContractDefinition":

            continue

        contracts.append(node)

    if not contracts:

        raise ValueError(
            "ContractDefinition not found"
        )

    if contract_name is None:

        return contracts[0]

    for contract in contracts:

        if contract.get(
            "name"
        ) == contract_name:

            return contract

    raise ValueError(
        f"Contract not found: {contract_name}"
    )


def expression_to_text(node):

    if not node:
        return "unknown expression"

    node_type = node.get("nodeType")

    if node_type == "Identifier":
        return node.get(
            "name",
            "<unknown>"
        )

    if node_type == "Literal":
        return node.get(
            "value",
            "<literal>"
        )

    if node_type == "MemberAccess":

        base = expression_to_text(
            node.get("expression")
        )

        member = node.get(
            "memberName",
            "<member>"
        )

        return f"{base}.{member}"

    if node_type == "Assignment":

        left = expression_to_text(
            node.get("leftHandSide")
        )

        right = expression_to_text(
            node.get("rightHandSide")
        )

        operator = node.get(
            "operator",
            "="
        )

        return f"{left} {operator} {right}"

    if node_type == "BinaryOperation":

        left = expression_to_text(
            node.get("leftExpression")
        )

        right = expression_to_text(
            node.get("rightExpression")
        )

        operator = node.get(
            "operator",
            "?"
        )

        return f"{left} {operator} {right}"

    if node_type == "FunctionCall":

        function_name = expression_to_text(
            node.get("expression")
        )

        arguments = [
            expression_to_text(argument)
            for argument in node.get(
                "arguments",
                []
            )
        ]

        return (
            f"{function_name}"
            f"({', '.join(arguments)})"
        )

    return f"<{node_type}>"


def extract_security_facts(function):

    facts = []

    function_name = function.get(
        "name",
        ""
    )

    modifiers = []

    for modifier in function.get(
        "modifiers",
        []
    ):

        modifier_name = modifier.get(
            "modifierName",
            {}
        ).get(
            "name",
            "<unknown>"
        )

        modifiers.append(
            modifier_name
        )

    body = function.get(
        "body",
        {}
    )

    for statement in body.get(
        "statements",
        []
    ):

        expression = statement.get(
            "expression",
            {}
        )

        node_type = expression.get(
            "nodeType"
        )

        if node_type == "Assignment":

            left = expression_to_text(
                expression.get(
                    "leftHandSide"
                )
            )

            right = expression_to_text(
                expression.get(
                    "rightHandSide"
                )
            )

            facts.append({
                "type": "STATE_WRITE",
                "function": function_name,
                "target": left,
                "value": right,
                "modifiers": modifiers,
            })

        elif node_type == "FunctionCall":

            function_name_text = expression_to_text(
                expression.get(
                    "expression"
                )
            )

            if function_name_text == "require":

                facts.append({
                    "type": "REQUIRE_CHECK",
                    "function": function_name,
                    "expression": expression_to_text(
                        expression
                    ),
                    "modifiers": modifiers,
                })

                arguments = expression.get(
                    "arguments",
                    []
                )

                if len(arguments) >= 2:

                    revert_message = expression_to_text(
                        arguments[1]
                    )

                    facts.append({
                        "type": "REVERT_MESSAGE",
                        "function": function_name,
                        "message": revert_message,
                    })

            else:

                facts.append({
                    "type": "FUNCTION_CALL",
                    "function": function_name,
                    "callee": function_name_text,
                    "modifiers": modifiers,
                })

    return facts


def analyze_function(function):

    name = function.get(
        "name",
        ""
    )

    visibility = function.get(
        "visibility",
        "<unknown>"
    )

    mutability = function.get(
        "stateMutability",
        "<unknown>"
    )

    parameter_data = []

    parameters = function.get(
        "parameters",
        {}
    )

    for parameter in parameters.get(
        "parameters",
        []
    ):

        parameter_data.append({
            "name": parameter.get(
                "name",
                ""
            ),
            "type": parameter.get(
                "typeDescriptions",
                {}
            ).get(
                "typeString",
                "<unknown>"
            ),
        })

    modifiers = []

    for modifier in function.get(
        "modifiers",
        []
    ):

        modifier_name = modifier.get(
            "modifierName",
            {}
        ).get(
            "name",
            "<unknown>"
        )

        modifiers.append(
            modifier_name
        )

    facts = extract_security_facts(
        function
    )

    return {
        "name": name,
        "kind": function.get(
            "kind",
            "<unknown>"
        ),
        "visibility": visibility,
        "state_mutability": mutability,
        "parameters": parameter_data,
        "modifiers": modifiers,
        "security_facts": facts,
    }


def analyze_constructor(function):

    facts = extract_security_facts(
        function
    )

    calls_disable_initializers = False

    for fact in facts:

        if (
            fact.get("type") == "FUNCTION_CALL"
            and fact.get("callee") == "_disableInitializers"
        ):

            calls_disable_initializers = True

    return {
        "present": True,
        "calls_disable_initializers": (
            calls_disable_initializers
        ),
        "security_facts": facts,
    }


def analyze_contract(contract):

    functions = []

    constructor = None

    for node in contract.get(
        "nodes",
        []
    ):

        if node.get(
            "nodeType"
        ) != "FunctionDefinition":

            continue

        if node.get(
            "kind"
        ) == "constructor":

            constructor = analyze_constructor(
                node
            )

        else:

            functions.append(
                analyze_function(
                    node
                )
            )

    state_variables = []

    for node in contract.get(
        "nodes",
        []
    ):

        if node.get(
            "nodeType"
        ) != "VariableDeclaration":

            continue

        name = node.get(
            "name",
            "<unknown>"
        )

        type_name = node.get(
            "typeDescriptions",
            {}
        ).get(
            "typeString",
            "<unknown>"
        )

        state_variables.append({
            "name": name,
            "type": type_name,
        })

    inheritance = []

    for base in contract.get(
        "baseContracts",
        []
    ):

        base_name = base.get(
            "baseName",
            {}
        ).get(
            "name",
            "<unknown>"
        )

        inheritance.append(
            base_name
        )

    return {
        "contract": contract.get(
            "name"
        ),
        "kind": contract.get(
            "contractKind"
        ),
        "inheritance": inheritance,
        "state_variables": state_variables,
        "constructor": constructor,
        "security_properties": {
            "constructor_present": (
                constructor is not None
            ),
            "implementation_lock_present": (
                constructor is not None
                and constructor.get(
                    "calls_disable_initializers",
                    False
                )
            ),
        },
        "functions": functions,
    }


def main():

    ast = load_ast()

    contract = get_contract(
        ast
    )

    result = analyze_contract(
        contract
    )

    print("=" * 60)
    print("STRUCTURED SECURITY FACTS")
    print("=" * 60)

    print(
        json.dumps(
            result,
            indent=2
        )
    )


if __name__ == "__main__":
    main()
